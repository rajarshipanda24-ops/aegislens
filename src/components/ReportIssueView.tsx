import { useEffect, useState } from 'react';
import { CheckCircle2, Flag } from 'lucide-react';
import type { IssueReport } from '../types/forensics';

interface ReportIssueViewProps {
  issues: IssueReport[];
  draftTarget?: string | null;
  onAddIssue: (issue: IssueReport) => void;
}

export default function ReportIssueView({
  issues,
  draftTarget,
  onAddIssue,
}: ReportIssueViewProps) {
  const [category, setCategory] = useState<IssueReport['category']>('False Positive');
  const [severity, setSeverity] = useState<IssueReport['severity']>('Medium');
  const [target, setTarget] = useState('');
  const [description, setDescription] = useState('');
  const [reporterEmail, setReporterEmail] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmation, setConfirmation] = useState<string | null>(null);

  useEffect(() => {
    if (draftTarget) {
      setTarget(draftTarget);
    }
  }, [draftTarget]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setConfirmation(null);

    if (!target.trim()) {
      setError('Specify the affected URL, PDF hash, or forensic rule.');
      return;
    }
    if (description.trim().length < 12) {
      setError('Provide an issue description of at least 12 characters.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await fetch('/api/issues', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          category,
          severity,
          target: target.trim(),
          description: description.trim(),
          reporterEmail: reporterEmail.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || 'Could not submit issue report.');
        return;
      }

      onAddIssue(data as IssueReport);
      setTarget('');
      setDescription('');
      setReporterEmail('');
      setConfirmation(`Issue ${(data as IssueReport).id} logged for triage.`);
    } catch {
      setError('Network error submitting issue report.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-start">
      <section className="lg:col-span-6 rounded-xl border border-slate-800 bg-[#0D1322]/94 p-6 sm:p-8 space-y-5">
        <div className="space-y-1.5">
          <h1 className="font-display text-2xl sm:text-3xl font-semibold tracking-tight text-slate-100">
            Report Inspection Issue
          </h1>
          <p className="text-sm text-slate-300">
            Flag false positives, missed malicious indicators, PDF parser edge cases, or threat-intelligence sync discrepancies.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="issue-category" className="block text-xs font-medium text-slate-300 mb-1.5">
                Issue Category
              </label>
              <select
                id="issue-category"
                value={category}
                onChange={(e) => setCategory(e.target.value as IssueReport['category'])}
                className="w-full rounded-lg border border-slate-700 bg-[#070B14] px-3 py-2 text-sm text-slate-100 focus:border-sky-400 focus:outline-none"
              >
                <option value="False Positive">False Positive</option>
                <option value="False Negative">False Negative</option>
                <option value="Parser Bug">Parser Bug</option>
                <option value="Threat Intel Sync">Threat Intel Sync</option>
              </select>
            </div>

            <div>
              <label htmlFor="issue-severity" className="block text-xs font-medium text-slate-300 mb-1.5">
                Severity
              </label>
              <select
                id="issue-severity"
                value={severity}
                onChange={(e) => setSeverity(e.target.value as IssueReport['severity'])}
                className="w-full rounded-lg border border-slate-700 bg-[#070B14] px-3 py-2 text-sm text-slate-100 focus:border-sky-400 focus:outline-none"
              >
                <option value="Low">Low</option>
                <option value="Medium">Medium</option>
                <option value="High">High</option>
              </select>
            </div>
          </div>

          <div>
            <label htmlFor="issue-target" className="block text-xs font-medium text-slate-300 mb-1.5">
              Affected Target (URL, PDF SHA-256, or Component)
            </label>
            <input
              id="issue-target"
              type="text"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="https://example.org/file.pdf or SHA-256"
              className="w-full rounded-lg border border-slate-700 bg-[#070B14] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-400 focus:outline-none focus:ring-1 focus:ring-sky-400"
            />
          </div>

          <div>
            <label htmlFor="issue-description" className="block text-xs font-medium text-slate-300 mb-1.5">
              Technical Details
            </label>
            <textarea
              id="issue-description"
              rows={4}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Describe the expected verdict, observed heuristic weight, or reproduction steps…"
              className="w-full rounded-lg border border-slate-700 bg-[#070B14] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-400 focus:outline-none focus:ring-1 focus:ring-sky-400"
            />
          </div>

          <div>
            <label htmlFor="issue-email" className="block text-xs font-medium text-slate-300 mb-1.5">
              Contact Email (optional)
            </label>
            <input
              id="issue-email"
              type="email"
              value={reporterEmail}
              onChange={(e) => setReporterEmail(e.target.value)}
              placeholder="analyst@organization.org"
              className="w-full rounded-lg border border-slate-700 bg-[#070B14] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-sky-400 focus:outline-none focus:ring-1 focus:ring-sky-400"
            />
          </div>

          {error && (
            <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-xs text-rose-200">
              {error}
            </div>
          )}

          {confirmation && (
            <div role="status" className="flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-3 py-2 text-xs text-emerald-200">
              <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" aria-hidden="true" />
              <span>{confirmation}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-lg bg-sky-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60 transition-colors"
          >
            {submitting ? 'Submitting…' : 'Submit Issue Report'}
          </button>
        </form>
      </section>

      <section className="lg:col-span-6 rounded-xl border border-slate-800 bg-[#0D1322]/94 p-6 sm:p-8 space-y-5">
        <div className="space-y-1">
          <h2 className="font-display text-xl font-semibold text-slate-100">
            Recent Triage Queue
          </h2>
          <p className="text-xs text-slate-400">
            Logged discrepancy tickets and parser feedback.
          </p>
        </div>

        <div className="space-y-3">
          {issues.length === 0 ? (
            <div className="rounded-lg border border-slate-800 bg-[#070B14] p-8 text-center text-sm text-slate-400">
              No issue reports have been logged yet.
            </div>
          ) : (
            issues.map((issue) => (
              <article
                key={issue.id}
                className="rounded-lg border border-slate-800 bg-[#070B14] p-4 space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs text-slate-400">
                    <Flag className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                    <span className="font-mono text-slate-200">{issue.id}</span>
                    <span aria-hidden="true">·</span>
                    <span>{issue.category}</span>
                    <span aria-hidden="true">·</span>
                    <span
                      className={
                        issue.severity === 'High'
                          ? 'text-rose-400 font-medium'
                          : issue.severity === 'Medium'
                            ? 'text-amber-400 font-medium'
                            : 'text-slate-300'
                      }
                    >
                      {issue.severity}
                    </span>
                  </div>
                  <span className="font-mono text-xs text-sky-300">{issue.status}</span>
                </div>

                <div className="font-mono text-xs text-slate-100 break-all">
                  {issue.target}
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  {issue.description}
                </p>
              </article>
            ))
          )}
        </div>
      </section>
    </div>
  );
}
