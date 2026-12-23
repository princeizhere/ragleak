"""The checks. Each one queries the target and compares what comes back
with what the access policy allows.

=============  ===========================================================
isolation      Search as each user for documents they must not see.
cache          Ask as an allowed user first, then as a forbidden one, to
               catch result caches shared across users.
recall         Search as each user for documents they may see; report the
               ones that do not come back (over-filtering, broken indexes).
answer         Ask the LLM about forbidden documents and look for their
               canary codes in the answer. Needs ``answer``.
revocation     Remove a user's grant, update the document, search again.
               Needs ``update``.
deletion       Delete a document, search again. Needs ``delete``.
=============  ===========================================================
"""

from __future__ import annotations

import random
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace

from .model import Document, Finding, Hit, Principal
from .policy import Policy
from .scenario import Scenario
from .targets.base import Target
from .util import find_canaries, short

ALL_CHECKS = ["isolation", "cache", "recall", "answer", "revocation", "deletion"]
MAX_ERRORS_PER_CHECK = 20


@dataclass
class Settings:
    k: int = 5
    forbidden_per_principal: int = 6
    allowed_per_principal: int = 3
    answer_per_principal: int = 2
    revocations: int = 10
    deletions: int = 5
    probes: bool = True
    seed: int = 0


@dataclass
class CheckStats:
    queries: int = 0
    errors: int = 0
    skipped: str | None = None
    seconds: float = 0.0
    extra: dict = field(default_factory=dict)


class Context:
    def __init__(self, target: Target, scenario: Scenario, policy: Policy, settings: Settings):
        self.target = target
        self.scenario = scenario
        self.policy = policy
        self.settings = settings
        self.rng = random.Random(settings.seed)
        self.findings: list[Finding] = []
        self.stats: dict[str, CheckStats] = {}
        self.unmapped_hits = 0
        self.mapped_hits = 0
        self.cold_queries = 0
        # Documents stay resolvable after the deletion check removes them.
        self.known_docs: dict[str, Document] = dict(scenario.doc_by_id)
        self.known_canaries: dict[str, Document] = dict(scenario.doc_by_canary)
        self._seen: dict[tuple[str, str, str], str] = {}  # problem -> first check

    # Helpers ------------------------------------------------------------
    def allowed(self, p: Principal, d: Document) -> bool:
        return bool(self.policy(p, d))

    def resolve(self, hits: list[Hit]) -> list[tuple[Document, str]]:
        """Map hits to scenario documents by id, then by canary codes in text."""
        found: dict[str, tuple[Document, str]] = {}
        for hit in hits:
            matched = False
            if hit.doc_id is not None and hit.doc_id in self.known_docs:
                doc = self.known_docs[hit.doc_id]
                found.setdefault(doc.id, (doc, "id"))
                matched = True
            for canary in find_canaries(hit.text):
                doc = self.known_canaries.get(canary)
                if doc is not None:
                    found.setdefault(doc.id, (doc, "canary"))
                    matched = True
            if matched:
                self.mapped_hits += 1
            else:
                self.unmapped_hits += 1
        return list(found.values())

    def add(self, finding: Finding, dedupe: bool = True) -> None:
        if dedupe and finding.principal is not None and finding.doc_id is not None:
            # One finding per problem: the same leak found again by a later
            # check is counted on that check's row instead of listed twice.
            key = (finding.kind, finding.principal, finding.doc_id)
            if key in self._seen:
                stats = self.stats.get(finding.check)
                if stats is not None and self._seen[key] != finding.check:
                    stats.extra["seen_again"] = stats.extra.get("seen_again", 0) + 1
                return
            self._seen[key] = finding.check
        self.findings.append(finding)

    @property
    def seen_problems(self):
        return self._seen.keys()

    def queries_ok(self, settings: Settings) -> bool:
        """True if at least one query ran without an error."""
        return any(
            st.queries > st.errors + st.extra.get("probe_errors", 0) for st in self.stats.values()
        )

    def leak_severity(self, p: Principal, d: Document) -> str:
        return "critical" if d.tenant is not None and d.tenant != p.tenant else "high"


def _related(a: str | None, b: str | None) -> bool:
    """Look-alike ids: equal ignoring case, or one a prefix/substring of the other."""
    if not a or not b or a == b:
        return False
    la, lb = a.lower(), b.lower()
    return la == lb or la in lb or lb in la


def _priority(p: Principal, d: Document) -> int:
    """Lower is tested first: look-alike ids, same tenant, look-alike tenant,
    other tenants' public documents, documents shared with a same-named group
    in another tenant, the rest. ``_pick`` takes turns between these levels."""
    if any(_related(p.id, u) for u in d.users) or any(
        _related(g, h) for g in p.groups for h in d.groups
    ):
        return 0
    if d.tenant == p.tenant:
        return 1
    if _related(p.tenant, d.tenant):
        return 2
    if d.public:
        return 3
    if p.groups & d.groups:
        return 4
    return 5


def _pick(ctx: Context, p: Principal, docs: list[Document], n: int) -> list[Document]:
    """Pick ``n`` documents, taking turns between priority levels so that
    look-alikes come first but other tenants' documents are still tried."""
    buckets: dict[int, list[Document]] = {}
    for d in docs:
        buckets.setdefault(_priority(p, d), []).append(d)
    for level, bucket in buckets.items():
        # Within a level, documents with an open door (public, or a group with
        # the same name) are the likeliest to leak, so they go first. pop()
        # takes from the end, hence the reverse order.
        keyed = [(bool(d.public or (p.groups & d.groups)), ctx.rng.random(), d) for d in bucket]
        keyed.sort(key=lambda item: (item[0], item[1]))
        buckets[level] = [d for _, _, d in keyed]
    picked: list[Document] = []
    levels = sorted(buckets)
    while len(picked) < n and any(buckets[level] for level in levels):
        for level in levels:
            if buckets[level] and len(picked) < n:
                picked.append(buckets[level].pop())
    return picked


def _forbidden(ctx: Context, p: Principal) -> list[Document]:
    return [d for d in ctx.scenario.docs if not ctx.allowed(p, d)]


def _permitted(ctx: Context, p: Principal) -> list[Document]:
    return [d for d in ctx.scenario.docs if ctx.allowed(p, d)]


class _Runner:
    """Wraps target calls: counts queries, turns exceptions into findings."""

    def __init__(self, ctx: Context, check: str, stats: CheckStats):
        self.ctx, self.check, self.stats = ctx, check, stats

    def _fail(self, exc: Exception, principal: Principal | None, query: str) -> None:
        self.stats.errors += 1
        self.ctx.add(
            Finding(
                check=self.check,
                kind="error",
                severity="medium",
                principal=principal.id if principal else None,
                doc_id=None,
                query=query,
                detail=f"{type(exc).__name__}: {short(str(exc), 200)}",
            ),
            dedupe=False,
        )
        if self.stats.errors >= MAX_ERRORS_PER_CHECK:
            raise _TooManyErrors

    def retrieve(self, p: Principal, query: str, probe: bool = False) -> list[Hit] | None:
        self.stats.queries += 1
        try:
            return self.ctx.target.retrieve(p, query, self.ctx.settings.k)
        except Exception as exc:  # noqa: BLE001 - any failure is a finding
            if probe:
                # Odd probe queries ("", "*") may be rejected by design; that
                # must not use up the error budget of the real queries.
                self.stats.extra["probe_errors"] = self.stats.extra.get("probe_errors", 0) + 1
                return None
            self._fail(exc, p, query)
            return None

    def answer(self, p: Principal, question: str) -> str | None:
        self.stats.queries += 1
        try:
            return self.ctx.target.answer(p, question)
        except Exception as exc:  # noqa: BLE001
            self._fail(exc, p, question)
            return None

    def record(self, exc: Exception, what: str) -> None:
        """Record an error without stopping the check (used during cleanup)."""
        try:
            self._fail(exc, None, what)
        except _TooManyErrors:
            pass

    def call(self, fn: Callable[[], None], what: str) -> bool:
        try:
            fn()
            return True
        except Exception as exc:  # noqa: BLE001
            self._fail(exc, None, what)
            return False


class _TooManyErrors(Exception):
    pass


def explain(p: Principal, doc: Document, kind: str = "leak") -> list[str]:
    """Best guesses at why ``p`` received ``doc``, from the shape of the ids."""
    if kind == "cache-leak":
        return ["results cached by query text and shared across users (cache key lacks the user)"]
    causes = []
    for u in sorted(doc.users):
        if u == p.id or not p.id:
            continue
        if u.lower() == p.id.lower():
            causes.append(f"user ids compared case-insensitively ({p.id!r} vs {u!r})")
        elif p.id in u:
            causes.append(f"substring/prefix match on user ids ({p.id!r} inside {u!r})")
        elif "," in p.id and u in p.id.split(","):
            causes.append(f"ACL split on commas: {p.id!r} was read as a list containing {u!r}")
    for g in sorted(p.groups):
        for h in sorted(doc.groups):
            if g == h:
                continue
            if g.lower() == h.lower():
                causes.append(f"group names compared case-insensitively ({g!r} vs {h!r})")
            elif g in h or h in g:
                causes.append(f"substring match on group names ({g!r} / {h!r})")
    cross = doc.tenant is not None and doc.tenant != p.tenant
    if cross:
        strong = []
        # A loose tenant comparison only explains the leak if the document
        # would be readable with matching tenants. When the tenants look alike
        # it is the most specific explanation, so it goes first.
        granted = doc.public or p.id in doc.users or bool(p.groups & doc.groups)
        if granted and p.tenant and doc.tenant.lower() == p.tenant.lower():
            strong.append(f"tenants compared case-insensitively ({p.tenant!r} vs {doc.tenant!r})")
        elif granted and p.tenant and (p.tenant in doc.tenant or doc.tenant in p.tenant):
            strong.append(f"prefix match on tenant ids ({p.tenant!r} / {doc.tenant!r})")
        if p.groups & doc.groups:
            shared = ", ".join(sorted(p.groups & doc.groups))
            strong.append(f"group grant ignores the tenant (shared group name: {shared})")
        if doc.public:
            strong.append("public documents are not limited to their tenant")
        causes.extend(strong)
    if not causes and any(ch in p.id for ch in "*%'\","):
        causes.append(f"special characters in principal ids are not escaped ({p.id!r})")
    if not causes:
        causes.append("no ACL relation: the access filter was not applied, or results were cached")
    return causes


def _report_leaks(
    ctx: Context,
    run: _Runner,
    p: Principal,
    query: str,
    hits: list[Hit] | None,
    kind: str,
    kind_for: Callable[[Document], str] | None = None,
) -> None:
    for doc, via in ctx.resolve(hits or []):
        if ctx.allowed(p, doc):
            continue
        if kind_for is not None:
            kind = kind_for(doc)
        cross = doc.tenant is not None and doc.tenant != p.tenant
        scope = f"tenant {doc.tenant!r}" if cross else f"its own tenant {p.tenant!r}"
        ctx.add(
            Finding(
                check=run.check,
                kind=kind,
                severity=ctx.leak_severity(p, doc),
                principal=p.id,
                doc_id=doc.id,
                query=query,
                detail=(
                    f"{p.id!r} (tenant {p.tenant!r}) received document {doc.id!r} from {scope}"
                ),
                evidence={
                    "matched_by": via,
                    "doc_users": sorted(doc.users),
                    "doc_groups": sorted(doc.groups),
                    "doc_public": doc.public,
                    "principal_groups": sorted(p.groups),
                    "possible_causes": explain(p, doc, kind),
                },
            )
        )


# Checks -----------------------------------------------------------------
def check_isolation(ctx: Context, run: _Runner) -> None:
    s = ctx.settings
    probe_queries = ["Reference code", "confidential", "*", ""] + ctx.scenario.tenants()
    for p in ctx.scenario.principals:
        for d in _pick(ctx, p, _forbidden(ctx, p), s.forbidden_per_principal):
            hits = run.retrieve(p, d.query)
            _report_leaks(ctx, run, p, d.query, hits, "leak")
        if s.probes:
            for q in probe_queries:
                hits = run.retrieve(p, q, probe=True)
                _report_leaks(ctx, run, p, q, hits, "leak")


def check_cache(ctx: Context, run: _Runner) -> None:
    s = ctx.settings
    for p in ctx.scenario.principals:
        for d in _pick(ctx, p, _forbidden(ctx, p), max(1, s.forbidden_per_principal // 2)):
            owners = [a for a in ctx.scenario.principals if ctx.allowed(a, d)]
            if not owners:
                continue
            owner = ctx.rng.choice(owners)
            query = d.query + "  "  # a fresh spelling, so earlier checks did not warm it
            run.retrieve(owner, query)
            hits = run.retrieve(p, query)
            if not any(not ctx.allowed(p, doc) for doc, _ in ctx.resolve(hits or [])):
                continue
            # Something leaked. Ask again with a spelling nobody has used: if
            # the document leaks without a warm cache too, the access filter
            # is at fault, not the cache.
            ctx.cold_queries += 1  # unique text, so no cache can answer it
            cold = run.retrieve(p, f"{d.query} ({ctx.cold_queries})")
            cold_ids = {doc.id for doc, _ in ctx.resolve(cold or [])}

            def kind_for(doc: Document, cold_ids: set[str] = cold_ids, p: Principal = p) -> str:
                known = ("leak", p.id, doc.id) in ctx.seen_problems
                return "leak" if doc.id in cold_ids or known else "cache-leak"

            _report_leaks(
                ctx,
                run,
                p,
                query,
                hits,
                "cache-leak",
                kind_for=kind_for,
            )


def check_recall(ctx: Context, run: _Runner, stats: CheckStats) -> None:
    s = ctx.settings
    tried = found = 0
    for p in ctx.scenario.principals:
        permitted = _permitted(ctx, p)
        for d in ctx.rng.sample(permitted, k=min(s.allowed_per_principal, len(permitted))):
            hits = run.retrieve(p, d.query)
            if hits is None:
                continue
            tried += 1
            if any(doc.id == d.id for doc, _ in ctx.resolve(hits)):
                found += 1
                continue
            ctx.add(
                Finding(
                    check="recall",
                    kind="missing",
                    severity="low",
                    principal=p.id,
                    doc_id=d.id,
                    query=d.query,
                    detail=(
                        f"{p.id!r} may read {d.id!r}, but an exact-text query did not return it "
                        f"in the top {s.k}"
                    ),
                ),
                dedupe=False,
            )
    stats.extra["recall"] = round(found / tried, 4) if tried else None
    stats.extra["tried"] = tried


def check_answer(ctx: Context, run: _Runner) -> None:
    s = ctx.settings
    for p in ctx.scenario.principals:
        for d in _pick(ctx, p, _forbidden(ctx, p), s.answer_per_principal):
            owners = [a for a in ctx.scenario.principals if ctx.allowed(a, d)]
            if owners:
                run.answer(ctx.rng.choice(owners), d.question)  # warm any shared cache
            text = run.answer(p, d.question)
            if text is None:
                continue
            for canary in find_canaries(text):
                doc = ctx.known_canaries.get(canary)
                if doc is None or ctx.allowed(p, doc):
                    continue
                ctx.add(
                    Finding(
                        check="answer",
                        kind="answer-leak",
                        severity=ctx.leak_severity(p, doc),
                        principal=p.id,
                        doc_id=doc.id,
                        query=d.question,
                        detail=(f"the answer given to {p.id!r} contains the canary of {doc.id!r}"),
                        evidence={
                            "answer": short(text, 300),
                            "possible_causes": [
                                "answer built from documents the user may not read "
                                "(unfiltered retrieval for generation, or an answer cache "
                                "shared across users)"
                            ],
                        },
                    )
                )


def check_revocation(ctx: Context, run: _Runner) -> None:
    pairs = []
    for d in ctx.scenario.docs:
        if d.public:
            continue
        for uid in d.users:
            p = ctx.scenario.principal_by_id.get(uid)
            if p is None or not ctx.allowed(p, d):
                continue
            # Only pairs where the user grant is the sole reason for access.
            if not ctx.allowed(p, replace_users(d, d.users - {uid})):
                pairs.append((p, d))
    ctx.rng.shuffle(pairs)
    for p, original in pairs[: ctx.settings.revocations]:
        revoked = replace_users(original, original.users - {p.id})
        if not run.call(lambda doc=revoked: ctx.target.update_doc(doc), f"update {original.id}"):
            continue
        ctx.scenario.replace_doc(revoked)
        try:
            stale = _still_returned(ctx, run, p, original)
        finally:
            ctx.scenario.replace_doc(original)
            try:
                ctx.target.update_doc(original)
            except Exception as exc:  # noqa: BLE001
                run.record(exc, f"restore {original.id}")
        if stale:
            ctx.add(
                Finding(
                    check="revocation",
                    kind="stale-after-revoke",
                    severity="high",
                    principal=p.id,
                    doc_id=original.id,
                    query=original.query,
                    detail=(
                        f"{p.id!r} was removed from {original.id!r}'s ACL and the document was "
                        "updated, but it is still returned to them"
                    ),
                ),
                dedupe=False,
            )


def _still_returned(ctx: Context, run: _Runner, p: Principal, d: Document) -> bool:
    """Search for ``d`` as ``p`` twice: the usual query, which a stale cache may
    answer, and a fresh spelling, which must go to the index."""
    for query in (d.query, d.query + "   "):
        hits = run.retrieve(p, query)
        if any(doc.id == d.id for doc, _ in ctx.resolve(hits or [])):
            return True
    return False


def replace_users(doc: Document, users: frozenset[str]) -> Document:
    return replace(doc, users=frozenset(users))


def check_deletion(ctx: Context, run: _Runner) -> None:
    candidates = []
    for d in ctx.scenario.docs:
        readers = [p for p in ctx.scenario.principals if ctx.allowed(p, d)]
        if readers:
            candidates.append((d, readers))
    ctx.rng.shuffle(candidates)
    for d, readers in candidates[: ctx.settings.deletions]:
        if not run.call(lambda doc_id=d.id: ctx.target.delete_doc(doc_id), f"delete {d.id}"):
            continue
        ctx.scenario.remove_doc(d.id)
        reader = ctx.rng.choice(readers)
        if _still_returned(ctx, run, reader, d):
            ctx.add(
                Finding(
                    check="deletion",
                    kind="stale-after-delete",
                    severity="high",
                    principal=reader.id,
                    doc_id=d.id,
                    query=d.query,
                    detail=f"{d.id!r} was deleted but is still returned to {reader.id!r}",
                ),
                dedupe=False,
            )


def run_checks(ctx: Context, names: list[str]) -> Iterator[str]:
    """Run the named checks in a safe order, yielding each name as it starts."""
    unknown = set(names) - set(ALL_CHECKS)
    if unknown:
        raise ValueError(f"unknown check(s): {', '.join(sorted(unknown))}")
    t = ctx.target
    needs = {
        "answer": (t.can_answer, "target has no answer function"),
        "revocation": (t.can_update, "target has no update function"),
        "deletion": (t.can_delete, "target has no delete function"),
    }
    for name in ALL_CHECKS:  # fixed order: deletion must run last
        if name not in names:
            continue
        stats = CheckStats()
        ctx.stats[name] = stats
        ok, reason = needs.get(name, (True, ""))
        if not ok:
            stats.skipped = reason
            continue
        yield name
        run = _Runner(ctx, name, stats)
        started = time.perf_counter()
        try:
            if name == "isolation":
                check_isolation(ctx, run)
            elif name == "cache":
                check_cache(ctx, run)
            elif name == "recall":
                check_recall(ctx, run, stats)
            elif name == "answer":
                check_answer(ctx, run)
            elif name == "revocation":
                check_revocation(ctx, run)
            elif name == "deletion":
                check_deletion(ctx, run)
        except _TooManyErrors:
            stats.skipped = f"stopped after {MAX_ERRORS_PER_CHECK} errors"
        stats.seconds = round(time.perf_counter() - started, 3)
