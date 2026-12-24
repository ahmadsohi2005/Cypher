import { useEffect, useRef } from 'react';
import {
  FileText,
  HelpCircle,
  History,
  Link2,
  Network,
  Radar,
  ShieldAlert,
  X,
} from 'lucide-react';

const GUIDE_STEPS = [
  {
    title: 'Choose a tool',
    description:
      'Use the left navigation to open Network Diagnostics, URL Scanner, OSINT Recon, SIEM Log Analyzer, or DFIR & Response.',
    icon: Network,
  },
  {
    title: 'Enter a target or evidence',
    description:
      'Follow the selected tool’s input hints. The dashboard Quick Target Launcher can route a URL, IP/CIDR, domain, or email to a module.',
    icon: Radar,
  },
  {
    title: 'Run the analysis',
    description:
      'Start the scan and wait for its status to finish. Some checks use external services and may return incomplete results.',
    icon: Link2,
  },
  {
    title: 'Review and revisit',
    description:
      'Read the summary and supporting details. Open Scan History to find earlier activity.',
    icon: History,
  },
];

export default function BeginnerGuideModal({
  isOpen,
  isRequired,
  onContinue,
  onClose,
}) {
  const dialogRef = useRef(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return undefined;

    if (isOpen && !dialog.open) {
      dialog.showModal();
    } else if (!isOpen && dialog.open) {
      dialog.close();
    }

    return () => {
      if (dialog.open) dialog.close();
    };
  }, [isOpen]);

  const handleCancel = (event) => {
    event.preventDefault();
    if (!isRequired) onClose();
  };

  if (!isOpen) return null;

  return (
    <dialog
      ref={dialogRef}
      onCancel={handleCancel}
      aria-labelledby="beginner-guide-title"
      aria-describedby="beginner-guide-disclaimer"
      className="m-auto max-h-[90vh] w-[min(100%-2rem,44rem)] overflow-y-auto rounded-2xl border border-slate-700 bg-slate-950 p-0 text-slate-100 shadow-2xl backdrop:bg-black/75 backdrop:backdrop-blur-sm"
    >
      <div className="p-5 sm:p-7">
        <header className="flex items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-blue-400/30 bg-blue-500/10">
              <HelpCircle className="h-5 w-5 text-blue-300" aria-hidden="true" />
            </div>
            <div>
              <p className="text-xs font-mono uppercase tracking-wider text-blue-300">
                CYPHER • QUICK START
              </p>
              <h2
                id="beginner-guide-title"
                className="mt-1 text-xl font-bold text-white sm:text-2xl"
              >
                Beginner guide
              </h2>
              <p className="mt-1 text-sm text-slate-300">
                A quick guide to using the Security Operations Workbench.
              </p>
            </div>
          </div>
          {!isRequired && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close beginner guide"
              className="rounded-lg p-2 text-slate-400 transition-colors hover:bg-slate-800 hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-400"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          )}
        </header>

        <section
          aria-labelledby="beginner-guide-disclaimer-title"
          className="mt-6 rounded-xl border border-amber-500/40 bg-amber-950/30 p-4"
        >
          <h3
            id="beginner-guide-disclaimer-title"
            className="flex items-center gap-2 text-sm font-semibold text-amber-200"
          >
            <ShieldAlert className="h-4 w-4" aria-hidden="true" />
            Important disclaimer
          </h3>
          <p
            id="beginner-guide-disclaimer"
            className="mt-2 text-sm leading-relaxed text-amber-100/90"
          >
            Use Cypher only on systems you own or are explicitly authorized to
            assess. Results may be incomplete or incorrect and should be
            independently verified. Targets may be sent to external intelligence
            or screenshot providers, and uploaded logs are sent to the Cypher
            backend for analysis. Do not submit credentials, secrets, or data
            you are not authorized to share.
          </p>
        </section>

        <section aria-labelledby="beginner-guide-steps-title" className="mt-6">
          <h3
            id="beginner-guide-steps-title"
            className="text-sm font-semibold text-white"
          >
            How to get started
          </h3>
          <ol className="mt-3 space-y-3">
            {GUIDE_STEPS.map((step, index) => {
              const Icon = step.icon;
              return (
                <li
                  key={step.title}
                  className="flex gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-3"
                >
                  <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-slate-800 text-xs font-mono text-slate-300">
                    {index + 1}
                  </span>
                  <div className="min-w-0 flex-1">
                    <h4 className="flex items-center gap-2 text-sm font-medium text-slate-100">
                      <Icon className="h-4 w-4 text-blue-300" aria-hidden="true" />
                      {step.title}
                    </h4>
                    <p className="mt-1 text-xs leading-relaxed text-slate-400">
                      {step.description}
                    </p>
                  </div>
                </li>
              );
            })}
          </ol>
        </section>

        <p className="mt-4 flex items-start gap-2 text-xs leading-relaxed text-slate-400">
          <FileText className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          For log analysis, upload only files you are permitted to share. For
          file hashing in DFIR &amp; Response, follow the tool’s on-screen
          instructions.
        </p>

        <div className="mt-6 flex justify-end">
          <button
            type="button"
            autoFocus
            onClick={onContinue}
            className="rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-blue-500 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-300 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950"
          >
            {isRequired ? 'I Understand — Continue' : 'Close guide'}
          </button>
        </div>
      </div>
    </dialog>
  );
}
