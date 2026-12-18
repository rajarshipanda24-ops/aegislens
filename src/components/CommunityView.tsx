import { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, ShieldAlert, ShieldCheck, Star } from 'lucide-react';
import type { CommunityReview, RiskVerdict, ScanType } from '../types/forensics';

interface CommunityViewProps {
  reviews: CommunityReview[];
  draftTarget?: { target: string; type: ScanType; verdict: RiskVerdict } | null;
  onAddReview: (review: CommunityReview) => void;
}

const VERDICT_META: Record<RiskVerdict, { color: string; Icon: typeof ShieldCheck }> = {
  Safe: { color: 'text-emerald-400', Icon: ShieldCheck },
  Suspicious: { color: 'text-amber-400', Icon: AlertTriangle },
  Malicious: { color: 'text-rose-400', Icon: ShieldAlert },
};

export default function CommunityView({
  reviews,
  draftTarget,
  onAddReview,
}: CommunityViewProps) {
  const [filterVerdict, setFilterVerdict] = useState<'All' | RiskVerdict>('All');
  const [author, setAuthor] = useState('');
  const [role, setRole] = useState('');
  const [target, setTarget] = useState('');
  const [targetType, setTargetType] = useState<ScanType>('url');
  const [verdict, setVerdict] = useState<RiskVerdict>('Suspicious');
  const [confidence, setConfidence] = useState(4);
  const [comment, setComment] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  useEffect(() => {
    if (draftTarget) {
      setTarget(draftTarget.target);
      setTargetType(draftTarget.type);
      setVerdict(draftTarget.verdict);
    }
  }, [draftTarget]);

  const filteredReviews = useMemo(() => {
    if (filterVerdict === 'All') return reviews;
    return reviews.filter((r) => r.verdict === filterVerdict);
  }, [reviews, filterVerdict]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);

    if (author.trim().length < 2) {
      setError('Enter your name or analyst handle (at least 2 characters).');
      return;
    }
    if (!target.trim()) {
      setError('Specify the target URL or PDF filename.');
      return;
    }
    if (comment.trim().length < 8) {
      setError('Write a concise assessment (at least 8 characters).');
      return;
    }

    setSubmitting(true);
    try {
      const res = await fetch('/api/reviews', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          author: author.trim(),
          role: role.trim() || 'Security Analyst',
          target: target.trim(),
          targetType,
          verdict,
          confidence,
          comment: comment.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || 'Could not publish review.');
        return;
      }

      onAddReview(data as CommunityReview);
      setAuthor('');
      setRole('');
      setTarget('');
      setComment('');
      setConfidence(4);
      setSuccessMsg('Community review published to the threat feed.');
    } catch {
      setError('Network error submitting review.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
      {/* Left: Community Reviews Feed */}
      <section className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#0D1322]/94 p-6 sm:p-8 space-y-6">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
          <div className="space-y-1">
            <h1 className="font-display text-2xl sm:text-3xl font-semibold tracking-tight text-slate-100">
              Community Reviews
            </h1>
            <p className="text-sm text-slate-300">
              Peer-verified verdicts and field notes on suspicious URLs and PDF samples.
            </p>
          </div>

          <div
            role="group"
            aria-label="Filter community reviews"
            className="inline-flex rounded-lg border border-slate-800 bg-[#070B14] p-1 self-start"
          >
            {(['All', 'Safe', 'Suspicious', 'Malicious'] as const).map((item) => (
              <button
                key={item}
                type="button"
                onClick={() => setFilterVerdict(item)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${
                  filterVerdict === item
                    ? 'bg-slate-800 text-sky-300'
                    : 'text-slate-400 hover:text-slate-100'
                }`}
              >
                {item}
              </button>
            ))}
          </div>
        </div>

        <div className="space-y-4">
          {filteredReviews.length === 0 ? (
            <div className="rounded-lg border border-slate-800 bg-[#070B14] p-8 text-center text-sm text-slate-400">
              No reviews found for this verdict filter.
            </div>
          ) : (
            filteredReviews.map((rev) => {
              const meta = VERDICT_META[rev.verdict];
              return (
                <article
                  key={rev.id}
                  className="rounded-lg border border-slate-800 bg-[#070B14] p-5 space-y-3"
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 space-y-1">
                      <h2 className="font-mono text-sm font-medium text-slate-100 break-all">
                        {rev.target}
                      </h2>
                      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                        <span className="text-slate-300 font-medium">{rev.author}</span>
                        <span aria-hidden="true">·</span>
                        <span>{rev.role}</span>
                        <span aria-hidden="true">·</span>
                        <span className="uppercase font-mono">{rev.targetType}</span>
                        <span aria-hidden="true">·</span>
                        <time dateTime={rev.createdAt}>
                          {new Date(rev.createdAt).toLocaleDateString()}
                        </time>
                      </div>
                    </div>

                    <div className="flex items-center gap-3 shrink-0">
                      <span className={`inline-flex items-center gap-1.5 text-xs font-semibold ${meta.color}`}>
                        <meta.Icon className="h-4 w-4" aria-hidden="true" />
                        {rev.verdict}
                      </span>
                      <span className="inline-flex items-center gap-1 font-mono text-xs text-slate-300 tabular-nums">
                        <Star className="h-3.5 w-3.5 text-amber-400 fill-amber-400" aria-hidden="true" />
                        {rev.confidence}/5
                      </span>
                    </div>
                  </div>

                  <p className="text-sm text-slate-300 leading-relaxed">{rev.comment}</p>
                </article>
              );
            })
          )}
        </div>
      </section>

      {/* Right: Publish Review Form */}
      <section className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#0D1322]/94 p-6 sm:p-8 space-y-5">
        <div className="space-y-1">
          <h2 className="font-display text-xl font-semibold text-slate-100">
            Publish Analyst Review
          </h2>
          <p className="text-xs text-slate-400">
            Share reproducible findings for a URL or PDF artifact.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="review-author" className="block text-xs font-medium text-slate-300 mb-1.5">
                Analyst Name
              </label>
              <input
                id="review-author"
                type="text"
                value={author}
                onChange={(e) => setAuthor(e.target.value)}
                placeholder="e.g. Alex Rivera"
                className="w-full rounded-lg border border-slate-700 bg-[#070B14] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-400 focus:outline-none focus:ring-1 focus:ring-sky-400"
              />
            </div>

            <div>
              <label htmlFor="review-role" className="block text-xs font-medium text-slate-300 mb-1.5">
                Role
              </label>
              <input
                id="review-role"
                type="text"
                value={role}
                onChange={(e) => setRole(e.target.value)}
                placeholder="SOC Analyst"
                className="w-full rounded-lg border border-slate-700 bg-[#070B14] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-400 focus:outline-none focus:ring-1 focus:ring-sky-400"
              />
            </div>
          </div>

          <div>
            <label htmlFor="review-target" className="block text-xs font-medium text-slate-300 mb-1.5">
              Target URL or PDF Filename
            </label>
            <input
              id="review-target"
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="https://example.org/login or invoice.pdf"
              className="w-full rounded-lg border border-slate-700 bg-[#070B14] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-400 focus:outline-none focus:ring-1 focus:ring-sky-400"
            />
          </div>

          <div className="grid grid-cols-3 gap-3">
            <div>
              <label htmlFor="review-type" className="block text-xs font-medium text-slate-300 mb-1.5">
                Artifact
              </label>
              <select
                id="review-type"
                value={targetType}
                onChange={(e) => setTargetType(e.target.value as ScanType)}
                className="w-full rounded-lg border border-slate-700 bg-[#070B14] px-2.5 py-2 text-sm text-slate-100 focus:border-sky-400 focus:outline-none"
              >
                <option value="url">URL</option>
                <option value="pdf">PDF</option>
              </select>
            </div>

            <div>
              <label htmlFor="review-verdict" className="block text-xs font-medium text-slate-300 mb-1.5">
                Verdict
              </label>
              <select
                id="review-verdict"
                value={verdict}
                onChange={(e) => setVerdict(e.target.value as RiskVerdict)}
                className="w-full rounded-lg border border-slate-700 bg-[#070B14] px-2.5 py-2 text-sm text-slate-100 focus:border-sky-400 focus:outline-none"
              >
                <option value="Safe">Safe</option>
                <option value="Suspicious">Suspicious</option>
                <option value="Malicious">Malicious</option>
              </select>
            </div>

            <div>
              <label htmlFor="review-confidence" className="block text-xs font-medium text-slate-300 mb-1.5">
                Confidence
              </label>
              <select
                id="review-confidence"
                value={confidence}
                onChange={(e) => setConfidence(Number(e.target.value))}
                className="w-full rounded-lg border border-slate-700 bg-[#070B14] px-2.5 py-2 text-sm text-slate-100 font-mono focus:border-sky-400 focus:outline-none"
              >
                <option value={5}>5 / 5</option>
                <option value={4}>4 / 5</option>
                <option value={3}>3 / 5</option>
                <option value={2}>2 / 5</option>
                <option value={1}>1 / 5</option>
              </select>
            </div>
          </div>

          <div>
            <label htmlFor="review-comment" className="block text-xs font-medium text-slate-300 mb-1.5">
              Assessment Notes
            </label>
            <textarea
              id="review-comment"
              rows={4}
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              placeholder="Describe observed indicators, payload behavior, or verification notes…"
              className="w-full rounded-lg border border-slate-700 bg-[#070B14] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-400 focus:outline-none focus:ring-1 focus:ring-sky-400"
            />
          </div>

          {error && (
            <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-xs text-rose-200">
              {error}
            </div>
          )}

          {successMsg && (
            <div role="status" className="rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-3 py-2 text-xs text-emerald-200">
              {successMsg}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-lg bg-sky-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60 transition-colors"
          >
            {submitting ? 'Publishing…' : 'Submit Review'}
          </button>
        </form>
      </section>
    </div>
  );
}
