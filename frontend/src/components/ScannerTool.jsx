import { useState } from 'react';
import apiClient from '../utils/apiClient';
import { motion, AnimatePresence } from 'framer-motion';
import {
    ShieldAlert,
    ShieldCheck,
    AlertTriangle,
    Globe,
    Lock,
    Image as ImageIcon,
    Radar,
    Copy,
    Check,
    RotateCcw,
    Zap,
    AlertCircle,
    Skull,
} from 'lucide-react';
import LoadingSpinner from './LoadingSpinner';
import { saveActivity } from '../utils/historyManager';

const EXAMPLE_URL = 'https://cloudflare.com';

export default function ScannerTool() {
    const [url, setUrl] = useState('');
    const [loading, setLoading] = useState(false);
    const [results, setResults] = useState(null);
    const [advancedResults, setAdvancedResults] = useState(null);
    const [error, setError] = useState('');
    const [copiedKey, setCopiedKey] = useState(null);

    const copyToClipboard = (text, key) => {
        if (!text) return;
        const formatted = typeof text === 'object' ? JSON.stringify(text, null, 2) : String(text);
        navigator.clipboard.writeText(formatted);
        setCopiedKey(key);
        setTimeout(() => setCopiedKey(null), 2000);
    };

    const resetView = () => {
        setUrl('');
        setResults(null);
        setAdvancedResults(null);
        setError('');
    };

    const scanUrl = async (e) => {
        if (e) e.preventDefault();
        const cleanUrl = url.trim();
        if (!cleanUrl || loading) return;

        setLoading(true);
        setError('');
        setResults(null);
        setAdvancedResults(null);

        try {
            const [basicRes, advancedRes] = await Promise.allSettled([
                apiClient.post('/api/scanner/url', { url: cleanUrl }),
                apiClient.post('/api/scanner/advanced', { url: cleanUrl }),
            ]);

            const basicData =
                basicRes.status === 'fulfilled'
                    ? basicRes.value.data
                    : {
                          target: cleanUrl,
                          virustotal: {
                              status: 'error',
                              message: 'VirusTotal intelligence query failed or timed out.',
                          },
                          alienvault: {
                              status: 'error',
                              message: 'AlienVault OTX intelligence query failed or timed out.',
                          },
                      };

            const advancedData =
                advancedRes.status === 'fulfilled'
                    ? advancedRes.value.data
                    : {
                          target: cleanUrl,
                          phishing: { status: 'error', message: 'Heuristic scan could not be completed.' },
                          ssl: { status: 'failed', error: 'SSL inspection timed out or unreachable.' },
                          visual_capture: { status: 'failed', error: 'Visual capture could not be loaded.' },
                      };

            if (basicRes.status === 'rejected' && advancedRes.status === 'rejected') {
                const detail =
                    basicRes.reason?.response?.data?.detail || advancedRes.reason?.response?.data?.detail;
                throw new Error(detail || 'An error occurred during scanning. The server might be unreachable.');
            }

            setResults(basicData);
            setAdvancedResults(advancedData);

            const vtMalicious = basicData.virustotal?.stats?.malicious || 0;
            const isPhishing = advancedData.phishing?.status === 'malicious';
            const hasCompletedIntel =
                basicData.virustotal?.status === 'completed' &&
                basicData.alienvault?.status === 'completed' &&
                basicData.virustotal?.stats &&
                ['safe', 'malicious'].includes(advancedData.phishing?.status);
            const riskLevel = vtMalicious > 5 || isPhishing
                ? 'CRITICAL'
                : vtMalicious > 0
                  ? 'SUSPICIOUS'
                  : hasCompletedIntel
                    ? 'SAFE'
                    : 'INCOMPLETE';

            saveActivity({
                module: 'URL Scanner',
                action: 'Threat Analysis',
                target: cleanUrl,
                summary: `Threat Scan complete. Verdict: ${riskLevel} (${vtMalicious} malicious hits)`,
                fullResult: { basic: basicData, advanced: advancedData },
            });
        } catch (err) {
            setError(
                err.response?.data?.detail ||
                    err.message ||
                    'An error occurred during scanning. The server might be unreachable.'
            );
        } finally {
            setLoading(false);
        }
    };

    const generateVerdict = () => {
        if (!results && !advancedResults) return null;

        const vtStats = results?.virustotal?.stats;
        const vtMalicious = vtStats?.malicious || 0;
        const isPhishing = advancedResults?.phishing?.status === 'malicious';
        const isOffline =
            advancedResults?.ssl?.error?.includes('offline') ||
            advancedResults?.ssl?.error?.includes('Failed');
        const hasPulses = results?.alienvault?.pulse_count > 0;
        const hasVirusTotalResult =
            results?.virustotal?.status === 'completed' && Boolean(vtStats);
        const hasOtxResult = results?.alienvault?.status === 'completed';
        const hasHeuristicResult = ['safe', 'malicious'].includes(advancedResults?.phishing?.status);
        const hasIncompleteScan =
            !hasVirusTotalResult || !hasOtxResult || !hasHeuristicResult;

        if (isOffline && (vtMalicious > 0 || hasPulses)) {
            return {
                level: 'NEUTRALIZED',
                icon: Skull,
                style: 'bg-slate-950/90 border-slate-600 text-slate-100',
                badge: 'bg-slate-700/60 text-slate-200 border-slate-500',
                title: 'Sinkholed or Offline Threat',
                description:
                    'This domain was previously flagged as malicious, but it is currently offline and cannot resolve an IP address.',
            };
        }

        if (vtMalicious > 5 || isPhishing) {
            const threatType = isPhishing
                ? `Phishing (Imitating ${advancedResults.phishing.flagged_brand})`
                : 'Malware / Malicious Host';
            return {
                level: 'CRITICAL',
                icon: ShieldAlert,
                style: 'bg-rose-950/55 border-rose-500/60 text-rose-100 shadow-[0_0_24px_rgba(244,63,94,0.2)]',
                badge: 'bg-rose-500/20 text-rose-200 border-rose-400/50',
                title: `Active ${threatType}`,
                description: `Flagged by ${vtMalicious} security vendor(s)${
                    hasPulses ? ' and linked to known threat campaigns' : ''
                }. Do not interact with this domain.`,
            };
        }

        if (vtMalicious > 0 || vtStats?.suspicious > 2) {
            return {
                level: 'WARNING',
                icon: AlertTriangle,
                style: 'bg-amber-950/50 border-amber-500/55 text-amber-100',
                badge: 'bg-amber-500/20 text-amber-200 border-amber-400/50',
                title: 'Suspicious — Proceed with Caution',
                description:
                    'Triggered warnings from security vendors. It may be compromised or hosting questionable content.',
            };
        }

        if (hasIncompleteScan) {
            return {
                level: 'INCOMPLETE',
                icon: AlertCircle,
                style: 'bg-slate-900/80 border-slate-500/60 text-slate-100',
                badge: 'bg-slate-700/60 text-slate-200 border-slate-500',
                title: 'Threat Scan Incomplete',
                description:
                    'One or more threat-intelligence checks did not return a completed result. This is not a clean bill of health; check the source messages below and try again.',
            };
        }

        return {
            level: 'SAFE',
            icon: ShieldCheck,
            style: 'bg-emerald-950/45 border-emerald-500/50 text-emerald-100',
            badge: 'bg-emerald-500/20 text-emerald-200 border-emerald-400/50',
            title: 'No Obvious Threats Detected',
            description:
                'No security vendors flagged this URL, and it does not match known typosquatting signatures.',
        };
    };

    const verdict = generateVerdict();
    const VerdictIcon = verdict?.icon;

    return (
        <section
            aria-labelledby="scanner-tool-heading"
            className="w-full bg-slate-900/70 backdrop-blur-2xl border border-slate-700/70 rounded-2xl shadow-[0_24px_80px_rgba(0,0,0,0.55)] p-5 sm:p-7 text-slate-100 relative overflow-hidden"
        >
            {/* Ambient Glow & Dot Grid */}
            <div
                aria-hidden="true"
                className="pointer-events-none absolute inset-0 bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:24px_24px] opacity-25"
            />
            <div
                aria-hidden="true"
                className="pointer-events-none absolute -top-24 -right-24 w-80 h-80 bg-rose-500/12 rounded-full blur-[100px]"
            />
            <div
                aria-hidden="true"
                className="pointer-events-none absolute -bottom-24 -left-24 w-72 h-72 bg-orange-500/10 rounded-full blur-[100px]"
            />

            {/* Header */}
            <header className="relative z-10 flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-5 mb-6 border-b border-slate-800/80">
                <div className="flex items-center gap-3.5">
                    <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-rose-500/20 to-orange-400/20 border border-rose-400/35 flex items-center justify-center shadow-[0_0_24px_rgba(244,63,94,0.2)] shrink-0">
                        <Radar className="w-5 h-5 text-rose-300" aria-hidden="true" />
                    </div>
                    <div>
                        <h1
                            id="scanner-tool-heading"
                            className="text-xl sm:text-2xl font-bold text-white tracking-tight"
                        >
                            Threat Intelligence Scanner
                        </h1>
                        <p className="text-sm text-slate-300 mt-0.5">
                            Analyze URLs against VirusTotal, AlienVault OTX, SSL validity, and typosquatting engines.
                        </p>
                    </div>
                </div>

                <div className="flex items-center gap-2 self-start sm:self-auto bg-slate-950/80 px-3 py-1.5 rounded-full border border-slate-700/80 text-xs font-mono text-rose-300">
                    <span className="w-2 h-2 rounded-full bg-rose-400 animate-pulse" aria-hidden="true" />
                    <span>{loading ? 'SCANNING TARGET' : 'ENGINE READY'}</span>
                </div>
            </header>

            {/* Input Panel */}
            <div className="relative z-10 bg-slate-950/70 border border-slate-800 rounded-2xl p-5 mb-6">
                <form onSubmit={scanUrl} className="space-y-3.5">
                    <div>
                        <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                            <label htmlFor="scanner-url-input" className="text-xs font-medium text-slate-200">
                                Target URL
                            </label>
                            <button
                                type="button"
                                onClick={() => {
                                    setUrl(EXAMPLE_URL);
                                    setError('');
                                }}
                                className="text-xs font-mono text-rose-300 hover:text-rose-200 hover:underline underline-offset-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-rose-400 rounded px-1"
                            >
                                Use example: {EXAMPLE_URL}
                            </button>
                        </div>
                        <div className="relative">
                            <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none">
                                <Globe className="w-4 h-4 text-slate-400" aria-hidden="true" />
                            </div>
                            <input
                                id="scanner-url-input"
                                type="text"
                                value={url}
                                onChange={(e) => setUrl(e.target.value)}
                                placeholder="https://example.com"
                                aria-describedby="scanner-url-hint"
                                disabled={loading}
                                className="w-full pl-10 pr-4 py-2.5 bg-slate-900/90 border border-slate-700 rounded-xl text-white font-mono text-sm placeholder-slate-400 focus:border-rose-400 focus:ring-2 focus:ring-rose-500/30 focus:outline-none transition-all disabled:opacity-50"
                                required
                            />
                        </div>
                        <p id="scanner-url-hint" className="mt-1 text-xs text-slate-400">
                            Include full protocol (e.g., https://) for accurate SSL and screenshot inspection.
                        </p>
                    </div>

                    <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5 pt-0.5">
                        <button
                            type="submit"
                            disabled={loading || !url.trim()}
                            className="flex-1 sm:flex-none px-6 py-2.5 bg-gradient-to-r from-rose-600 to-orange-500 hover:from-rose-500 hover:to-orange-400 text-white font-semibold rounded-xl shadow-[0_8px_24px_rgba(244,63,94,0.28)] disabled:opacity-50 disabled:cursor-not-allowed disabled:shadow-none focus:outline-none focus-visible:ring-2 focus-visible:ring-rose-300 transition-all flex items-center justify-center gap-2 text-sm"
                        >
                            <Zap className="w-4 h-4" aria-hidden="true" />
                            <span>{loading ? 'Analyzing target...' : 'Scan Target'}</span>
                        </button>

                        <button
                            type="button"
                            onClick={resetView}
                            disabled={loading}
                            className="px-4 py-2.5 bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 rounded-xl text-sm inline-flex items-center justify-center gap-2 transition-colors disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-rose-400"
                        >
                            <RotateCcw className="w-4 h-4" aria-hidden="true" />
                            <span>Clear</span>
                        </button>
                    </div>
                </form>
            </div>

            {/* Live Status Region */}
            <div aria-live="polite" aria-atomic="true" className="relative z-10">
                <AnimatePresence>
                    {error && (
                        <motion.div
                            key="error"
                            role="alert"
                            initial={{ opacity: 0, y: -8 }}
                            animate={{ opacity: 1, y: 0 }}
                            exit={{ opacity: 0 }}
                            className="p-4 bg-rose-950/45 border border-rose-500/45 text-rose-200 rounded-xl text-sm mb-5 flex items-start gap-3"
                        >
                            <AlertCircle className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" aria-hidden="true" />
                            <div>
                                <span className="font-semibold text-rose-100 block font-mono text-xs uppercase mb-0.5">
                                    Scan error
                                </span>
                                <span>{error}</span>
                            </div>
                        </motion.div>
                    )}

                    {loading && (
                        <motion.div
                            key="loading"
                            role="status"
                            initial={{ opacity: 0 }}
                            animate={{ opacity: 1 }}
                            exit={{ opacity: 0 }}
                            className="my-6"
                        >
                            <LoadingSpinner
                                text="Running threat intelligence, SSL inspection & visual capture..."
                                color="#fb7185"
                            />
                        </motion.div>
                    )}

                    {(results || advancedResults) && !loading && (
                        <motion.div
                            key="results"
                            initial={{ opacity: 0, y: 12 }}
                            animate={{ opacity: 1, y: 0 }}
                            transition={{ duration: 0.22 }}
                            className="space-y-5"
                        >
                            {/* Global Result Bar */}
                            <div className="flex items-center justify-between px-1">
                                <span className="text-xs font-mono text-emerald-300 inline-flex items-center gap-1.5">
                                    <span className="w-2 h-2 rounded-full bg-emerald-400" aria-hidden="true" />
                                    Threat report ready
                                </span>
                                <button
                                    type="button"
                                    onClick={() =>
                                        copyToClipboard(
                                            { basic: results, advanced: advancedResults },
                                            'raw-json'
                                        )
                                    }
                                    className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-300 hover:text-white bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg px-2.5 py-1 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-rose-400"
                                >
                                    {copiedKey === 'raw-json' ? (
                                        <>
                                            <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                                            <span>Copied JSON</span>
                                        </>
                                    ) : (
                                        <>
                                            <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                                            <span>Copy JSON</span>
                                        </>
                                    )}
                                </button>
                            </div>

                            {/* Threat Verdict Banner */}
                            {verdict && (
                                <div className={`p-5 sm:p-6 rounded-2xl border ${verdict.style}`}>
                                    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 pb-3 mb-3">
                                        <div className="flex items-center gap-2.5">
                                            <VerdictIcon className="w-6 h-6 shrink-0" aria-hidden="true" />
                                            <h2 className="text-lg sm:text-xl font-bold tracking-tight">
                                                {verdict.title}
                                            </h2>
                                        </div>
                                        <span
                                            className={`px-3 py-1 rounded-full font-mono font-bold text-xs tracking-wider uppercase border ${verdict.badge}`}
                                        >
                                            {verdict.level}
                                        </span>
                                    </div>
                                    <p className="text-sm opacity-95">{verdict.description}</p>
                                </div>
                            )}

                            {/* Phishing & SSL Row */}
                            {advancedResults && (
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
                                    <div
                                        className={`p-5 border rounded-2xl ${
                                            advancedResults.phishing?.status === 'malicious'
                                                ? 'bg-rose-950/35 border-rose-500/45'
                                                : 'bg-emerald-950/25 border-emerald-500/35'
                                        }`}
                                    >
                                        <h3
                                            className={`text-base font-bold mb-2 flex items-center gap-2 ${
                                                advancedResults.phishing?.status === 'malicious'
                                                    ? 'text-rose-300'
                                                    : 'text-emerald-300'
                                            }`}
                                        >
                                            {advancedResults.phishing?.status === 'malicious' ? (
                                                <ShieldAlert className="w-5 h-5" aria-hidden="true" />
                                            ) : (
                                                <ShieldCheck className="w-5 h-5" aria-hidden="true" />
                                            )}
                                            Typosquatting Engine
                                        </h3>
                                        <p className="text-slate-200 text-sm">
                                            {advancedResults.phishing?.message}
                                        </p>
                                        {advancedResults.phishing?.status === 'malicious' && (
                                            <span className="mt-3 inline-block bg-rose-500/20 text-rose-200 border border-rose-500/40 text-xs font-mono font-bold px-3 py-1 rounded-lg">
                                                Levenshtein Match: {advancedResults.phishing.distance}
                                            </span>
                                        )}
                                    </div>

                                    <div className="p-5 border border-slate-800 bg-slate-950/80 rounded-2xl">
                                        <h3 className="text-base font-bold mb-3 text-white flex items-center gap-2">
                                            <Lock className="w-5 h-5 text-rose-300" aria-hidden="true" />
                                            SSL/TLS Inspection
                                        </h3>
                                        {advancedResults.ssl?.status === 'success' ? (
                                            <div className="space-y-2.5 text-sm">
                                                <div className="flex justify-between gap-2 border-b border-slate-800 pb-2">
                                                    <span className="text-xs text-slate-400 uppercase font-mono">
                                                        Trust
                                                    </span>
                                                    <span
                                                        className={`font-semibold ${
                                                            advancedResults.ssl.trusted
                                                                ? 'text-emerald-300'
                                                                : 'text-amber-300'
                                                        }`}
                                                    >
                                                        {advancedResults.ssl.trusted ? 'Verified' : 'Unverified'}
                                                    </span>
                                                </div>
                                                <div className="flex justify-between gap-2 border-b border-slate-800 pb-2">
                                                    <span className="text-xs text-slate-400 uppercase font-mono">
                                                        Certificate
                                                    </span>
                                                    <span
                                                        className={`font-semibold ${
                                                            advancedResults.ssl.certificate_valid
                                                                ? 'text-emerald-300'
                                                                : 'text-rose-300'
                                                        }`}
                                                    >
                                                        {advancedResults.ssl.certificate_valid ? 'Valid' : 'Expired or not yet valid'}
                                                    </span>
                                                </div>
                                                <div className="flex justify-between gap-2 border-b border-slate-800 pb-2">
                                                    <span className="text-xs text-slate-400 uppercase font-mono">
                                                        Issuer
                                                    </span>
                                                    <span className="font-semibold text-slate-100 text-right">
                                                        {advancedResults.ssl.issuer}
                                                    </span>
                                                </div>
                                                <div className="flex justify-between gap-2 border-b border-slate-800 pb-2">
                                                    <span className="text-xs text-slate-400 uppercase font-mono">
                                                        Expires On
                                                    </span>
                                                    <span className="font-mono text-slate-200">
                                                        {advancedResults.ssl.expires}
                                                    </span>
                                                </div>
                                                <div className="flex justify-between gap-2 pt-0.5">
                                                    <span className="text-xs text-slate-400 uppercase font-mono">
                                                        Validity
                                                    </span>
                                                    <span
                                                        className={`font-bold font-mono ${
                                                            advancedResults.ssl.days_remaining < 30
                                                                ? 'text-rose-300'
                                                                : 'text-emerald-300'
                                                        }`}
                                                    >
                                                        {advancedResults.ssl.days_remaining} Days Remaining
                                                    </span>
                                                </div>
                                                {advancedResults.ssl.trust_error && (
                                                    <p className="text-amber-200 text-xs">
                                                        {advancedResults.ssl.trust_error}
                                                    </p>
                                                )}
                                            </div>
                                        ) : (
                                            <p className="text-rose-300 text-sm font-mono">
                                                {advancedResults.ssl?.error || 'Could not retrieve SSL certificate.'}
                                            </p>
                                        )}
                                    </div>
                                </div>
                            )}

                            {/* Visual Capture */}
                            {advancedResults?.visual_capture && (
                                <div className="p-5 border border-slate-800 bg-slate-950/80 rounded-2xl">
                                    <h3 className="text-base font-bold mb-3.5 text-white flex items-center gap-2">
                                        <ImageIcon className="w-5 h-5 text-rose-300" aria-hidden="true" />
                                        Safe Visual Capture
                                    </h3>
                                    {advancedResults.visual_capture.status === 'success' ? (
                                        <div className="border border-slate-700 rounded-xl overflow-hidden bg-black flex justify-center">
                                            <img
                                                src={advancedResults.visual_capture.image_data}
                                                alt={`Sandboxed screenshot of ${url}`}
                                                className="w-full max-h-[480px] object-contain"
                                            />
                                        </div>
                                    ) : (
                                        <p className="text-rose-200 bg-rose-950/35 p-3 rounded-xl border border-rose-500/35 text-sm font-mono">
                                            {advancedResults.visual_capture.error || 'Visual preview unavailable.'}
                                        </p>
                                    )}
                                </div>
                            )}

                            {/* VirusTotal & AlienVault OTX Row */}
                            {results && (
                                <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                                    <div className="p-5 border border-slate-800 bg-slate-950/80 rounded-2xl">
                                        <h3 className="text-base font-bold mb-4 text-white">
                                            VirusTotal Aggregate
                                        </h3>
                                        {results.virustotal?.status === 'queued' ? (
                                            <p className="text-sky-300 text-sm">{results.virustotal.message}</p>
                                        ) : results.virustotal?.stats ? (
                                            <div className="grid grid-cols-2 gap-3 text-center">
                                                <div className="p-3.5 bg-rose-500/10 border border-rose-500/30 rounded-xl">
                                                    <span className="block text-2xl font-bold font-mono text-rose-300">
                                                        {results.virustotal.stats.malicious}
                                                    </span>
                                                    <span className="text-xs font-mono uppercase text-rose-200/80">
                                                        Malicious
                                                    </span>
                                                </div>
                                                <div className="p-3.5 bg-amber-500/10 border border-amber-500/30 rounded-xl">
                                                    <span className="block text-2xl font-bold font-mono text-amber-300">
                                                        {results.virustotal.stats.suspicious}
                                                    </span>
                                                    <span className="text-xs font-mono uppercase text-amber-200/80">
                                                        Suspicious
                                                    </span>
                                                </div>
                                                <div className="p-3.5 bg-emerald-500/10 border border-emerald-500/30 rounded-xl">
                                                    <span className="block text-2xl font-bold font-mono text-emerald-300">
                                                        {results.virustotal.stats.harmless}
                                                    </span>
                                                    <span className="text-xs font-mono uppercase text-emerald-200/80">
                                                        Harmless
                                                    </span>
                                                </div>
                                                <div className="p-3.5 bg-slate-900 border border-slate-700 rounded-xl">
                                                    <span className="block text-2xl font-bold font-mono text-slate-200">
                                                        {results.virustotal.stats.undetected}
                                                    </span>
                                                    <span className="text-xs font-mono uppercase text-slate-400">
                                                        Undetected
                                                    </span>
                                                </div>
                                            </div>
                                        ) : (
                                            <p className="text-rose-300 text-sm">
                                                {results.virustotal?.message || 'Could not fetch VirusTotal data.'}
                                            </p>
                                        )}
                                    </div>

                                    <div className="p-5 border border-slate-800 bg-slate-950/80 rounded-2xl">
                                        <h3 className="text-base font-bold text-white mb-4">
                                            AlienVault OTX Pulses
                                        </h3>
                                        {results.alienvault?.status === 'completed' ? (
                                            <div>
                                                <p className="mb-3 text-slate-200 text-sm">
                                                    Associated Threat Campaigns:
                                                    <span
                                                        className={`ml-2 px-2.5 py-0.5 rounded-full text-xs font-mono font-bold border ${
                                                            results.alienvault.pulse_count > 0
                                                                ? 'bg-purple-500/20 text-purple-200 border-purple-500/40'
                                                                : 'bg-slate-900 text-slate-300 border-slate-700'
                                                        }`}
                                                    >
                                                        {results.alienvault.pulse_count}
                                                    </span>
                                                </p>

                                                {results.alienvault.pulse_count > 0 && (
                                                    <ul className="mt-2 space-y-2 max-h-44 overflow-y-auto pr-1 scrollbar-thin scrollbar-thumb-slate-700">
                                                        {results.alienvault.recent_pulses.map((pulse, idx) => (
                                                            <li
                                                                key={idx}
                                                                className="text-xs font-mono bg-slate-900 p-2.5 border border-slate-800 rounded-lg text-slate-200 flex items-start gap-2"
                                                            >
                                                                <AlertTriangle
                                                                    className="w-3.5 h-3.5 text-rose-400 shrink-0 mt-0.5"
                                                                    aria-hidden="true"
                                                                />
                                                                <span>{pulse}</span>
                                                            </li>
                                                        ))}
                                                    </ul>
                                                )}
                                            </div>
                                        ) : (
                                            <p className="text-rose-300 text-sm">
                                                {results.alienvault?.message || 'Could not fetch AlienVault data.'}
                                            </p>
                                        )}
                                    </div>
                                </div>
                            )}
                        </motion.div>
                    )}
                </AnimatePresence>
            </div>
        </section>
    );
}
