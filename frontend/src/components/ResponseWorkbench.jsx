import { useState } from 'react';
import {
    AlertTriangle,
    Check,
    ClipboardCheck,
    FileSearch,
    Fingerprint,
    RotateCcw,
    ShieldCheck,
} from 'lucide-react';

const MAX_FILE_BYTES = 250 * 1024 * 1024;
const HASH_LENGTHS = {
    32: 'MD5',
    40: 'SHA-1',
    64: 'SHA-256',
    96: 'SHA-384',
    128: 'SHA-512',
};
const HASH_ALGORITHMS = ['SHA-1', 'SHA-256', 'SHA-512'];

const PLAYBOOKS = [
    {
        id: 'suspicious-endpoint',
        title: 'Suspicious endpoint activity',
        description: 'A guided workflow for investigating a host with suspicious activity.',
        steps: [
            'Record the alert, timestamps, affected asset, and analyst handling the case.',
            'Preserve relevant logs and evidence before changing the endpoint.',
            'Review related user, process, and network activity in approved tools.',
            'Request authorization before isolating the endpoint or changing its state.',
            'Document containment decisions, evidence references, and follow-up monitoring.',
        ],
    },
    {
        id: 'suspected-account-compromise',
        title: 'Suspected account compromise',
        description: 'Triage suspicious authentication activity without automating account changes.',
        steps: [
            'Confirm the account, source, timeframe, and whether the activity is expected.',
            'Correlate failed and successful sign-ins with the account owner or service owner.',
            'Preserve relevant authentication and audit records.',
            'Request authorization before revoking sessions, resetting credentials, or disabling access.',
            'Verify recovery controls and monitor for further suspicious sign-ins.',
        ],
    },
    {
        id: 'suspicious-file',
        title: 'Suspicious file investigation',
        description: 'Use file identifiers and trusted internal tooling to scope a suspected file.',
        steps: [
            'Calculate and record a SHA-256 hash; preserve the original evidence securely.',
            'Check the hash against an approved threat-intelligence source and record its provenance.',
            'Search authorized endpoint telemetry for the same hash and affected assets.',
            'Request authorization before quarantining or deleting any file.',
            'Record findings, evidence locations, and required recovery or monitoring actions.',
        ],
    },
];

function bytesToHex(buffer) {
    return Array.from(new Uint8Array(buffer), (byte) =>
        byte.toString(16).padStart(2, '0')
    ).join('');
}

function detectHashAlgorithm(value) {
    const normalized = value.trim().toLowerCase();
    return /^[a-f0-9]+$/.test(normalized) ? HASH_LENGTHS[normalized.length] : null;
}

export default function ResponseWorkbench() {
    const [hashInput, setHashInput] = useState('');
    const [hashResults, setHashResults] = useState(null);
    const [hashError, setHashError] = useState('');
    const [hashLoading, setHashLoading] = useState(false);
    const [checkedSteps, setCheckedSteps] = useState({});
    const [copyMessage, setCopyMessage] = useState('');

    const analyzeHash = (event) => {
        event.preventDefault();
        const normalized = hashInput.trim().toLowerCase();
        const algorithm = detectHashAlgorithm(normalized);
        if (!algorithm) {
            setHashError('Enter a valid MD5, SHA-1, SHA-256, SHA-384, or SHA-512 hash.');
            setHashResults(null);
            return;
        }
        setHashError('');
        setHashResults({ source: 'provided', hashes: [{ algorithm, value: normalized }] });
    };

    const analyzeFile = async (event) => {
        const file = event.target.files?.[0];
        event.target.value = '';
        if (!file) return;
        if (file.size > MAX_FILE_BYTES) {
            setHashError('File exceeds the 250 MB in-browser analysis limit.');
            setHashResults(null);
            return;
        }
        if (!globalThis.crypto?.subtle) {
            setHashError('Secure browser cryptography is unavailable. Use a modern browser over HTTPS or localhost.');
            setHashResults(null);
            return;
        }

        setHashLoading(true);
        setHashError('');
        setHashResults(null);
        try {
            const buffer = await file.arrayBuffer();
            const hashes = await Promise.all(
                HASH_ALGORITHMS.map(async (algorithm) => ({
                    algorithm,
                    value: bytesToHex(await globalThis.crypto.subtle.digest(algorithm, buffer)),
                }))
            );
            setHashResults({
                source: 'file',
                filename: file.name,
                size: file.size,
                hashes,
            });
        } catch (error) {
            setHashError(`Could not calculate file hashes: ${error.message}`);
        } finally {
            setHashLoading(false);
        }
    };

    const copyHash = async (value) => {
        try {
            await navigator.clipboard.writeText(value);
            setCopyMessage('Hash copied.');
        } catch (error) {
            setCopyMessage(`Could not copy hash: ${error.message}`);
        }
    };

    const toggleStep = (playbookId, stepIndex) => {
        const key = `${playbookId}:${stepIndex}`;
        setCheckedSteps((current) => ({ ...current, [key]: !current[key] }));
    };

    const resetPlaybook = (playbookId) => {
        setCheckedSteps((current) =>
            Object.fromEntries(
                Object.entries(current).filter(([key]) => !key.startsWith(`${playbookId}:`))
            )
        );
    };

    return (
        <section className="w-full space-y-6 text-slate-100" aria-labelledby="response-workbench-title">
            <header className="rounded-2xl border border-slate-700/70 bg-slate-900/70 p-6 sm:p-8">
                <div className="flex items-start gap-4">
                    <div className="rounded-xl border border-cyan-400/30 bg-cyan-500/10 p-3">
                        <ShieldCheck className="h-6 w-6 text-cyan-300" aria-hidden="true" />
                    </div>
                    <div>
                        <h1 id="response-workbench-title" className="text-xl font-bold text-white">
                            DFIR &amp; Response
                        </h1>
                        <p className="mt-1 max-w-3xl text-sm text-slate-400">
                            Calculate file hashes locally and work through analyst-guided response checklists.
                            Playbooks do not execute containment or account changes.
                        </p>
                    </div>
                </div>
            </header>

            <section
                aria-labelledby="file-hash-title"
                className="rounded-2xl border border-slate-700/70 bg-slate-900/70 p-5 sm:p-7"
            >
                <div className="mb-5 flex items-center gap-3">
                    <Fingerprint className="h-5 w-5 text-cyan-300" aria-hidden="true" />
                    <div>
                        <h2 id="file-hash-title" className="font-semibold text-white">File hash analyzer</h2>
                        <p className="text-xs text-slate-400">Local file hashing for digital forensics and incident response</p>
                    </div>
                </div>

                <div className="grid gap-5 lg:grid-cols-2">
                    <div className="space-y-4">
                        <label className="block text-xs font-medium text-slate-300" htmlFor="file-hash-input">
                            Validate a known hash
                        </label>
                        <form onSubmit={analyzeHash} className="flex flex-col gap-2 sm:flex-row">
                            <input
                                id="file-hash-input"
                                type="text"
                                value={hashInput}
                                onChange={(event) => setHashInput(event.target.value)}
                                maxLength={128}
                                spellCheck="false"
                                autoComplete="off"
                                placeholder="Paste MD5, SHA-1, SHA-256, SHA-384, or SHA-512"
                                className="min-w-0 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 font-mono text-xs text-white placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                            />
                            <button
                                type="submit"
                                className="rounded-lg border border-cyan-400/40 bg-cyan-500/15 px-4 py-2 text-sm font-medium text-cyan-200 hover:bg-cyan-500/25"
                            >
                                Validate hash
                            </button>
                        </form>

                        <div className="rounded-xl border border-dashed border-slate-700 bg-slate-950/60 p-4">
                            <label htmlFor="file-hash-upload" className="flex cursor-pointer items-center gap-3">
                                <FileSearch className="h-5 w-5 shrink-0 text-cyan-300" aria-hidden="true" />
                                <span>
                                    <span className="block text-sm font-medium text-slate-200">Choose a file to hash</span>
                                    <span className="block text-xs text-slate-500">Up to 250 MB; file contents stay in this browser.</span>
                                </span>
                            </label>
                            <input
                                id="file-hash-upload"
                                type="file"
                                onChange={analyzeFile}
                                className="sr-only"
                            />
                        </div>
                    </div>

                    <div className="min-h-36 rounded-xl border border-slate-800 bg-slate-950/70 p-4">
                        {hashLoading ? (
                            <p role="status" className="text-sm text-cyan-200">Calculating SHA-1, SHA-256, and SHA-512…</p>
                        ) : hashError ? (
                            <p role="alert" className="text-sm text-rose-300">{hashError}</p>
                        ) : hashResults ? (
                            <div className="space-y-3">
                                <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
                                    <Check className="h-4 w-4" aria-hidden="true" />
                                    {hashResults.source === 'file'
                                        ? `${hashResults.filename} · ${(hashResults.size / 1024).toFixed(1)} KB`
                                        : 'Hash format validated'}
                                </div>
                                {hashResults.hashes.map(({ algorithm, value }) => (
                                    <div key={algorithm} className="flex items-start justify-between gap-3">
                                        <div className="min-w-0">
                                            <span className="block text-[10px] font-semibold uppercase tracking-wide text-slate-500">{algorithm}</span>
                                            <code className="break-all font-mono text-xs text-slate-200">{value}</code>
                                        </div>
                                        <button
                                            type="button"
                                            onClick={() => copyHash(value)}
                                            aria-label={`Copy ${algorithm} hash`}
                                            className="shrink-0 rounded border border-slate-700 px-2 py-1 text-[10px] text-slate-300 hover:bg-slate-800"
                                        >
                                            Copy
                                        </button>
                                    </div>
                                ))}
                                <p className="text-xs text-amber-200/90">
                                    Hashes are identifiers, not verdicts. No online reputation lookup was performed.
                                </p>
                                {copyMessage && <p role="status" className="text-xs text-slate-400">{copyMessage}</p>}
                            </div>
                        ) : (
                            <p className="text-sm text-slate-500">File hashes and validated identifiers will appear here.</p>
                        )}
                    </div>
                </div>
                <p className="mt-4 flex items-start gap-2 text-xs text-slate-500">
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    Files are processed locally using the browser&apos;s Web Crypto API. SHA-1 is provided for legacy identification only.
                </p>
            </section>

            <section aria-labelledby="playbooks-title" className="space-y-4">
                <div className="flex items-center gap-3">
                    <ClipboardCheck className="h-5 w-5 text-emerald-300" aria-hidden="true" />
                    <div>
                        <h2 id="playbooks-title" className="font-semibold text-white">Lightweight response playbooks</h2>
                        <p className="text-xs text-slate-400">Guided tasks for analysts; review and authorize operational changes separately.</p>
                    </div>
                </div>
                <div className="grid gap-4 xl:grid-cols-3">
                    {PLAYBOOKS.map((playbook) => {
                        const completed = playbook.steps.filter((_, index) =>
                            checkedSteps[`${playbook.id}:${index}`]
                        ).length;
                        return (
                            <article key={playbook.id} className="rounded-2xl border border-slate-700/70 bg-slate-900/70 p-5">
                                <div className="mb-4 flex items-start justify-between gap-3">
                                    <div>
                                        <h3 className="text-sm font-semibold text-white">{playbook.title}</h3>
                                        <p className="mt-1 text-xs leading-relaxed text-slate-400">{playbook.description}</p>
                                    </div>
                                    <button
                                        type="button"
                                        onClick={() => resetPlaybook(playbook.id)}
                                        aria-label={`Reset ${playbook.title}`}
                                        className="rounded-lg border border-slate-700 p-2 text-slate-400 hover:bg-slate-800 hover:text-white"
                                    >
                                        <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                                    </button>
                                </div>
                                <p className="mb-3 text-[10px] font-mono uppercase tracking-wide text-slate-500">
                                    {completed} / {playbook.steps.length} steps complete
                                </p>
                                <ol className="space-y-3">
                                    {playbook.steps.map((step, index) => {
                                        const key = `${playbook.id}:${index}`;
                                        return (
                                            <li key={key}>
                                                <label className="flex cursor-pointer items-start gap-2.5 text-xs leading-relaxed text-slate-300">
                                                    <input
                                                        type="checkbox"
                                                        checked={Boolean(checkedSteps[key])}
                                                        onChange={() => toggleStep(playbook.id, index)}
                                                        className="mt-0.5 accent-emerald-400"
                                                    />
                                                    <span>{step}</span>
                                                </label>
                                            </li>
                                        );
                                    })}
                                </ol>
                            </article>
                        );
                    })}
                </div>
            </section>
        </section>
    );
}
