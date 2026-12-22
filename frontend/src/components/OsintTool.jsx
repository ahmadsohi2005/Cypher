import { useState } from 'react';
import apiClient from '../utils/apiClient';
import { motion, AnimatePresence } from 'framer-motion';
import {
    Search,
    Globe,
    Server,
    Mail,
    ShieldAlert,
    ShieldCheck,
    MapPin,
    Copy,
    Check,
    ExternalLink,
    AlertCircle,
    Zap,
    History,
    Network,
    Layers,
    RotateCcw,
    FileText,
    Terminal,
} from 'lucide-react';
import LoadingSpinner from './LoadingSpinner';
import { saveActivity } from '../utils/historyManager';

const TARGET_TYPES = [
    {
        id: 'domain',
        label: 'Domain Recon',
        icon: Globe,
        desc: 'WHOIS, DNS, subdomains, headers & Wayback archive',
        placeholder: 'e.g., netflix.com or target-corp.org',
        example: 'cloudflare.com',
        hint: 'Enter a root domain without https:// or trailing paths.',
    },
    {
        id: 'ip',
        label: 'IP Intelligence',
        icon: Server,
        desc: 'Geolocation, ASN, proxy detection & abuse reputation',
        placeholder: 'e.g., 8.8.8.8 or 104.244.42.1',
        example: '8.8.8.8',
        hint: 'Enter a valid IPv4 or IPv6 address.',
    },
    {
        id: 'email',
        label: 'Email Breach Audit',
        icon: Mail,
        desc: 'Credential leak checks & phishing heuristic scoring',
        placeholder: 'e.g., admin@target-corp.org',
        example: 'admin@example.com',
        hint: 'Format: name@domain.com',
    },
];

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export default function OsintTool() {
    const [target, setTarget] = useState('');
    const [targetType, setTargetType] = useState('domain');
    const [scanStateByType, setScanStateByType] = useState({});
    const [copiedKey, setCopiedKey] = useState(null);

    const currentScan = scanStateByType[targetType] || {};
    const loading = Boolean(currentScan.loading);
    const results = currentScan.results || null;
    const error = currentScan.error || '';
    const currentTypeObj = TARGET_TYPES.find((t) => t.id === targetType) || TARGET_TYPES[0];
    const ActiveIcon = currentTypeObj.icon;

    const copyToClipboard = (text, key) => {
        if (!text) return;
        const formatted = typeof text === 'object' ? JSON.stringify(text, null, 2) : String(text);
        navigator.clipboard.writeText(formatted);
        setCopiedKey(key);
        setTimeout(() => setCopiedKey(null), 2000);
    };

    const handleTypeChange = (nextType) => {
        setTargetType(nextType);
    };

    const resetView = () => {
        setTarget('');
        setScanStateByType((current) => ({
            ...current,
            [targetType]: { ...current[targetType], results: null, error: '' },
        }));
    };

    const applyExample = () => {
        setTarget(currentTypeObj.example);
        setScanStateByType((current) => ({
            ...current,
            [targetType]: { ...current[targetType], error: '' },
        }));
    };

    const runOsintScan = async (e) => {
        if (e) e.preventDefault();
        const cleanTarget = target.trim();
        if (!cleanTarget || currentScan.loading) return;

        if (targetType === 'email' && !EMAIL_REGEX.test(cleanTarget)) {
            setScanStateByType((current) => ({
                ...current,
                [targetType]: {
                    ...current[targetType],
                    error: 'Enter a valid email address (e.g., admin@example.com).',
                },
            }));
            return;
        }

        const requestType = targetType;
        setScanStateByType((current) => ({
            ...current,
            [requestType]: {
                ...current[requestType],
                loading: true,
                error: '',
            },
        }));

        try {
            const response = await apiClient.post('/api/osint/scan', {
                target: cleanTarget,
                target_type: requestType,
            });
            setScanStateByType((current) => ({
                ...current,
                [requestType]: { ...current[requestType], results: response.data },
            }));
            saveActivity({
                module: 'OSINT',
                action: `${requestType.charAt(0).toUpperCase() + requestType.slice(1)} Recon`,
                target: cleanTarget,
                summary:
                    response.data.breaches?.exposed_data?.length > 0
                        ? `Compromised leaks found: ${response.data.breaches.exposed_data.join(', ')}`
                        : response.data.threatfox?.malware_hits > 0
                          ? `Malware hits detected: ${response.data.threatfox.malware_hits}`
                          : 'Intel gathered successfully',
                fullResult: response.data,
            });
        } catch (err) {
            setScanStateByType((current) => ({
                ...current,
                [requestType]: {
                    ...current[requestType],
                    error:
                        err.response?.data?.detail ||
                    err.response?.data?.error ||
                    'An error occurred while gathering OSINT intelligence.',
                },
            }));
        } finally {
            setScanStateByType((current) => ({
                ...current,
                [requestType]: { ...current[requestType], loading: false },
            }));
        }
    };

    return (
        <section
            aria-labelledby="osint-tool-heading"
            className="w-full bg-slate-900/70 backdrop-blur-2xl border border-slate-700/70 rounded-2xl shadow-[0_24px_80px_rgba(0,0,0,0.55)] p-5 sm:p-7 text-slate-100 relative overflow-hidden"
        >
            {/* Ambient Glow & Subtle Dot Pattern */}
            <div
                aria-hidden="true"
                className="pointer-events-none absolute inset-0 bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:24px_24px] opacity-25"
            />
            <div
                aria-hidden="true"
                className="pointer-events-none absolute -top-24 -right-24 w-80 h-80 bg-purple-600/12 rounded-full blur-[100px]"
            />
            <div
                aria-hidden="true"
                className="pointer-events-none absolute -bottom-24 -left-24 w-72 h-72 bg-fuchsia-500/10 rounded-full blur-[100px]"
            />

            {/* Header */}
            <header className="relative z-10 flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-5 mb-6 border-b border-slate-800/80">
                <div className="flex items-center gap-3.5">
                    <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-purple-500/20 to-fuchsia-500/20 border border-purple-400/35 flex items-center justify-center shadow-[0_0_24px_rgba(168,85,247,0.2)] shrink-0">
                        <Search className="w-5 h-5 text-purple-300" aria-hidden="true" />
                    </div>
                    <div>
                        <h1
                            id="osint-tool-heading"
                            className="text-xl sm:text-2xl font-bold text-white tracking-tight"
                        >
                            OSINT Intelligence
                        </h1>
                        <p className="text-sm text-slate-300 mt-0.5">
                            Passive reconnaissance, credential breach audits, and infrastructure profiling.
                        </p>
                    </div>
                </div>

                <div className="flex items-center gap-2 self-start sm:self-auto bg-slate-950/80 px-3 py-1.5 rounded-full border border-slate-700/80 text-xs font-mono text-purple-300">
                    <span className="w-2 h-2 rounded-full bg-purple-400 animate-pulse" aria-hidden="true" />
                    <span>{loading ? 'AGGREGATING INTEL' : 'ENGINE READY'}</span>
                </div>
            </header>

            {/* Target Type Selector */}
            <nav aria-label="OSINT investigation type" className="relative z-10 mb-5">
                <div
                    role="tablist"
                    aria-label="Select target type"
                    className="grid grid-cols-1 sm:grid-cols-3 gap-2.5"
                >
                    {TARGET_TYPES.map((type) => {
                        const Icon = type.icon;
                        const isActive = targetType === type.id;
                        return (
                            <button
                                key={type.id}
                                type="button"
                                role="tab"
                                aria-selected={isActive}
                                aria-controls={`osint-panel-${type.id}`}
                                onClick={() => handleTypeChange(type.id)}
                                className={`flex items-center justify-center gap-2.5 px-4 py-3 rounded-xl font-medium text-sm transition-all border focus:outline-none focus-visible:ring-2 focus-visible:ring-purple-400 ${
                                    isActive
                                        ? 'bg-gradient-to-r from-purple-600/25 to-fuchsia-500/20 text-purple-200 border-purple-400/55 shadow-[0_0_20px_rgba(168,85,247,0.2)]'
                                        : 'bg-slate-950/60 text-slate-300 border-slate-800 hover:bg-slate-800/70 hover:text-white hover:border-slate-700'
                                }`}
                            >
                                <Icon
                                    className={`w-4 h-4 ${isActive ? 'text-purple-300' : 'text-slate-400'}`}
                                    aria-hidden="true"
                                />
                                <span>{type.label}</span>
                            </button>
                        );
                    })}
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 mt-2 px-1 text-xs text-slate-300">
                    <span className="inline-flex items-center gap-1.5 font-mono">
                        <Terminal className="w-3.5 h-3.5 text-purple-300" aria-hidden="true" />
                        <span>{currentTypeObj.desc}</span>
                    </span>
                    <button
                        type="button"
                        onClick={applyExample}
                        className="text-purple-300 hover:text-purple-200 hover:underline underline-offset-2 font-mono focus:outline-none focus-visible:ring-2 focus-visible:ring-purple-400 rounded px-1"
                    >
                        Use example: {currentTypeObj.example}
                    </button>
                </div>
            </nav>

            {/* Input Form Panel */}
            <div
                id={`osint-panel-${targetType}`}
                role="tabpanel"
                className="relative z-10 bg-slate-950/70 border border-slate-800 rounded-2xl p-5 mb-6"
            >
                <form onSubmit={runOsintScan} className="space-y-3.5">
                    <div>
                        <label
                            htmlFor="osint-target-input"
                            className="block text-xs font-medium text-slate-200 mb-1.5"
                        >
                            Scope target ({targetType.toUpperCase()})
                        </label>
                        <div className="relative">
                            <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none">
                                <ActiveIcon className="w-4 h-4 text-slate-400" aria-hidden="true" />
                            </div>
                            <input
                                id="osint-target-input"
                                type={targetType === 'email' ? 'email' : 'text'}
                                value={target}
                                onChange={(e) => setTarget(e.target.value)}
                                placeholder={currentTypeObj.placeholder}
                                aria-describedby="osint-target-hint"
                                disabled={loading}
                                className="w-full pl-10 pr-4 py-2.5 bg-slate-900/90 border border-slate-700 rounded-xl text-white font-mono text-sm placeholder-slate-400 focus:border-purple-400 focus:ring-2 focus:ring-purple-500/30 focus:outline-none transition-all disabled:opacity-50"
                                required
                            />
                        </div>
                        <p id="osint-target-hint" className="mt-1 text-xs text-slate-400">
                            {currentTypeObj.hint}
                        </p>
                    </div>

                    <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5 pt-0.5">
                        <button
                            type="submit"
                            disabled={loading || !target.trim()}
                            className="flex-1 sm:flex-none px-6 py-2.5 bg-gradient-to-r from-purple-600 to-fuchsia-500 hover:from-purple-500 hover:to-fuchsia-400 text-white font-semibold rounded-xl shadow-[0_8px_24px_rgba(168,85,247,0.28)] disabled:opacity-50 disabled:cursor-not-allowed disabled:shadow-none focus:outline-none focus-visible:ring-2 focus-visible:ring-purple-300 transition-all flex items-center justify-center gap-2 text-sm"
                        >
                            <Zap className="w-4 h-4" aria-hidden="true" />
                            <span>{loading ? 'Gathering intel...' : 'Launch OSINT'}</span>
                        </button>

                        <button
                            type="button"
                            onClick={resetView}
                            disabled={loading}
                            className="px-4 py-2.5 bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 rounded-xl text-sm inline-flex items-center justify-center gap-2 transition-colors disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-purple-400"
                        >
                            <RotateCcw className="w-4 h-4" aria-hidden="true" />
                            <span>Clear</span>
                        </button>
                    </div>
                </form>
            </div>

            {/* Live Status Region */}
            <div aria-live="polite" aria-atomic="true" className="relative z-10">
                <AnimatePresence mode="wait">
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
                                    OSINT error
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
                                text="Harvesting passive telemetry, breach records & DNS trees..."
                                color="#c084fc"
                            />
                        </motion.div>
                    )}

                    {results && !loading && (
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
                                    Intelligence gathered
                                </span>
                                <button
                                    type="button"
                                    onClick={() => copyToClipboard(results, 'raw-json')}
                                    className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-300 hover:text-white bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg px-2.5 py-1 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-purple-400"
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

                            {/* Synthesized Markdown Briefing */}
                            {results.markdown_report && (
                                <div className="bg-slate-950/90 rounded-2xl overflow-hidden border border-slate-800">
                                    <div className="bg-slate-900/90 px-4 sm:px-5 py-3 border-b border-slate-800 flex items-center justify-between gap-2">
                                        <div className="flex items-center gap-2 text-slate-200 text-xs font-mono font-semibold">
                                            <FileText className="w-4 h-4 text-purple-300" aria-hidden="true" />
                                            <span>OSINT_Synthesized_Briefing.md</span>
                                        </div>
                                        <button
                                            type="button"
                                            onClick={() => copyToClipboard(results.markdown_report, 'report')}
                                            className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 hover:text-white text-xs font-mono transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-purple-400"
                                        >
                                            {copiedKey === 'report' ? (
                                                <>
                                                    <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                                                    <span>Copied</span>
                                                </>
                                            ) : (
                                                <>
                                                    <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                                                    <span>Copy Brief</span>
                                                </>
                                            )}
                                        </button>
                                    </div>
                                    <pre className="p-5 text-emerald-300 font-mono text-xs sm:text-sm overflow-x-auto whitespace-pre-wrap leading-relaxed max-h-80 scrollbar-thin scrollbar-thumb-slate-700">
                                        {results.markdown_report}
                                    </pre>
                                </div>
                            )}

                            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
                                {/* EMAIL: PHISHING HEURISTICS & BREACHES */}
                                {targetType === 'email' && (
                                    <div className="col-span-1 md:col-span-2 space-y-5">
                                        {results.heuristics && (
                                            <div
                                                className={`p-5 border rounded-2xl ${
                                                    results.heuristics.risk_level === 'High'
                                                        ? 'bg-amber-950/35 border-amber-500/45'
                                                        : 'bg-slate-950/80 border-slate-800'
                                                }`}
                                            >
                                                <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                                                    <h2
                                                        className={`text-base font-bold flex items-center gap-2 ${
                                                            results.heuristics.risk_level === 'High'
                                                                ? 'text-amber-300'
                                                                : 'text-emerald-300'
                                                        }`}
                                                    >
                                                        {results.heuristics.risk_level === 'High' ? (
                                                            <ShieldAlert className="w-5 h-5" aria-hidden="true" />
                                                        ) : (
                                                            <ShieldCheck className="w-5 h-5" aria-hidden="true" />
                                                        )}
                                                        <span>
                                                            {results.heuristics.risk_level === 'High'
                                                                ? 'Phishing Indicators Detected'
                                                                : 'No Obvious Phishing Patterns'}
                                                        </span>
                                                    </h2>
                                                    <span
                                                        className={`px-2.5 py-0.5 rounded-full text-xs font-mono font-bold uppercase border ${
                                                            results.heuristics.risk_level === 'High'
                                                                ? 'bg-amber-500/10 text-amber-300 border-amber-500/35'
                                                                : 'bg-emerald-500/10 text-emerald-300 border-emerald-500/35'
                                                        }`}
                                                    >
                                                        RISK: {results.heuristics.risk_level}
                                                    </span>
                                                </div>
                                                {results.heuristics.warnings?.length > 0 && (
                                                    <ul className="space-y-1.5 mt-3">
                                                        {results.heuristics.warnings.map((warn, idx) => (
                                                            <li
                                                                key={idx}
                                                                className="text-xs text-amber-200 font-mono flex items-start gap-2 bg-amber-950/25 p-2.5 rounded-lg border border-amber-500/25"
                                                            >
                                                                <span aria-hidden="true">•</span>
                                                                <span>{warn}</span>
                                                            </li>
                                                        ))}
                                                    </ul>
                                                )}
                                            </div>
                                        )}

                                        {results.breaches && (
                                            <div
                                                className={`p-5 border rounded-2xl ${
                                                    results.breaches.exposed_data?.length > 0
                                                        ? 'bg-rose-950/35 border-rose-500/45'
                                                        : 'bg-emerald-950/25 border-emerald-500/35'
                                                }`}
                                            >
                                                <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                                                    <h2
                                                        className={`text-base font-bold flex items-center gap-2 ${
                                                            results.breaches.exposed_data?.length > 0
                                                                ? 'text-rose-300'
                                                                : 'text-emerald-300'
                                                        }`}
                                                    >
                                                        {results.breaches.exposed_data?.length > 0 ? (
                                                            <ShieldAlert className="w-5 h-5" aria-hidden="true" />
                                                        ) : (
                                                            <ShieldCheck className="w-5 h-5" aria-hidden="true" />
                                                        )}
                                                        <span>
                                                            {results.breaches.exposed_data?.length > 0
                                                                ? 'Sensitive Data Compromised in Leaks'
                                                                : 'No Known Breaches Found'}
                                                        </span>
                                                    </h2>
                                                    <span
                                                        className={`px-2.5 py-0.5 rounded-full text-xs font-mono font-bold uppercase border ${
                                                            results.breaches.exposed_data?.length > 0
                                                                ? 'bg-rose-500/10 text-rose-300 border-rose-500/35'
                                                                : 'bg-emerald-500/10 text-emerald-300 border-emerald-500/35'
                                                        }`}
                                                    >
                                                        {results.breaches.exposed_data?.length > 0
                                                            ? 'COMPROMISED'
                                                            : 'CLEAN'}
                                                    </span>
                                                </div>
                                                {results.breaches.exposed_data?.length > 0 && (
                                                    <div className="mt-3">
                                                        <p className="text-slate-200 text-xs font-mono mb-2.5">
                                                            Exposed identity and security categories:
                                                        </p>
                                                        <div className="flex flex-wrap gap-2">
                                                            {results.breaches.exposed_data.map((item, idx) => (
                                                                <span
                                                                    key={idx}
                                                                    className="px-3 py-1 bg-rose-500/20 text-rose-200 border border-rose-500/40 rounded-lg font-mono font-semibold text-xs"
                                                                >
                                                                    {item}
                                                                </span>
                                                            ))}
                                                        </div>
                                                    </div>
                                                )}
                                            </div>
                                        )}
                                    </div>
                                )}

                                {/* DOMAIN: WEB SCRAPER METADATA */}
                                {targetType === 'domain' && results.scraper?.status === 'success' && (
                                    <div className="p-5 border border-slate-800 rounded-2xl bg-slate-950/80 md:col-span-2">
                                        <h2 className="text-base font-bold mb-4 text-white flex items-center gap-2">
                                            <Globe className="w-5 h-5 text-purple-300" aria-hidden="true" />
                                            Live Infrastructure & Header Scrape
                                        </h2>
                                        <div className="space-y-3 font-mono text-xs">
                                            <div>
                                                <span className="block text-slate-400 uppercase mb-1">DOM Title</span>
                                                <p className="text-slate-100 bg-slate-900/90 p-3 border border-slate-800 rounded-xl">
                                                    {results.scraper.title || 'N/A'}
                                                </p>
                                            </div>
                                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                                                <div>
                                                    <span className="block text-slate-400 uppercase mb-1">
                                                        Server Technology
                                                    </span>
                                                    <p className="text-purple-300 bg-slate-900/90 p-3 border border-slate-800 rounded-xl">
                                                        {results.scraper.server || 'Undisclosed'}
                                                    </p>
                                                </div>
                                                {results.whois?.status === 'success' && (
                                                    <div>
                                                        <span className="block text-slate-400 uppercase mb-1">
                                                            Domain Expiration
                                                        </span>
                                                        <p className="text-emerald-300 bg-slate-900/90 p-3 border border-slate-800 rounded-xl">
                                                            {results.whois.expiration || 'N/A'}
                                                        </p>
                                                    </div>
                                                )}
                                            </div>
                                            {results.scraper.description && (
                                                <div>
                                                    <span className="block text-slate-400 uppercase mb-1">
                                                        Meta Description
                                                    </span>
                                                    <p className="text-slate-200 bg-slate-900/90 p-3 border border-slate-800 rounded-xl italic font-sans text-sm">
                                                        {results.scraper.description}
                                                    </p>
                                                </div>
                                            )}
                                        </div>
                                    </div>
                                )}

                                {/* THREAT REPUTATION (IP & DOMAIN) */}
                                {(targetType === 'ip' || targetType === 'domain') &&
                                    (results.threatfox ||
                                        (targetType === 'ip' && results.abuseipdb?.status === 'success')) && (
                                        <div className="p-5 border border-slate-800 rounded-2xl bg-slate-950/80 md:col-span-2">
                                            <h2 className="text-base font-bold mb-4 text-white flex items-center gap-2">
                                                <ShieldAlert className="w-5 h-5 text-purple-300" aria-hidden="true" />
                                                Global Threat Reputation Scoring
                                            </h2>
                                            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                                                {results.threatfox && (
                                                    <div
                                                        className={`p-4 rounded-xl border ${
                                                            results.threatfox.malware_hits > 0
                                                                ? 'bg-rose-500/10 border-rose-500/35'
                                                                : 'bg-slate-900/90 border-slate-800'
                                                        }`}
                                                    >
                                                        <span className="text-xs font-mono text-slate-400 block uppercase mb-1">
                                                            Malware Indicators (ThreatFox)
                                                        </span>
                                                        <span
                                                            className={`text-2xl font-bold font-mono ${
                                                                results.threatfox.malware_hits > 0
                                                                    ? 'text-rose-300'
                                                                    : 'text-emerald-300'
                                                            }`}
                                                        >
                                                            {results.threatfox.malware_hits} Hits
                                                        </span>
                                                    </div>
                                                )}

                                                {targetType === 'ip' && results.abuseipdb?.status === 'success' && (
                                                    <div
                                                        className={`p-4 rounded-xl border ${
                                                            results.abuseipdb.abuse_score > 20
                                                                ? 'bg-amber-500/10 border-amber-500/35'
                                                                : 'bg-slate-900/90 border-slate-800'
                                                        }`}
                                                    >
                                                        <span className="text-xs font-mono text-slate-400 block uppercase mb-1">
                                                            Abuse Confidence (AbuseIPDB)
                                                        </span>
                                                        <span
                                                            className={`text-2xl font-bold font-mono ${
                                                                results.abuseipdb.abuse_score > 20
                                                                    ? 'text-amber-300'
                                                                    : 'text-emerald-300'
                                                            }`}
                                                        >
                                                            {results.abuseipdb.abuse_score} / 100
                                                        </span>
                                                        <p className="text-xs font-mono text-slate-400 mt-1">
                                                            From {results.abuseipdb.total_reports} telemetry reports
                                                        </p>
                                                    </div>
                                                )}
                                            </div>
                                        </div>
                                    )}

                                {/* IP GEOLOCATION */}
                                {targetType === 'ip' && results.geolocation?.status === 'success' && (
                                    <div className="p-5 border border-slate-800 rounded-2xl bg-slate-950/80 md:col-span-2">
                                        <h2 className="text-base font-bold mb-4 text-white flex items-center gap-2">
                                            <MapPin className="w-5 h-5 text-purple-300" aria-hidden="true" />
                                            Autonomous System & Geolocation
                                        </h2>
                                        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 font-mono text-xs">
                                            <div className="bg-slate-900/90 p-4 rounded-xl border border-slate-800">
                                                <span className="text-slate-400 block uppercase mb-1">Location</span>
                                                <span className="font-bold text-white block truncate text-sm">
                                                    {results.geolocation.city || 'Unknown'},{' '}
                                                    {results.geolocation.country}
                                                </span>
                                            </div>
                                            <div className="bg-slate-900/90 p-4 rounded-xl border border-slate-800">
                                                <span className="text-slate-400 block uppercase mb-1">ISP</span>
                                                <span className="font-bold text-white block truncate text-sm">
                                                    {results.geolocation.isp || 'N/A'}
                                                </span>
                                            </div>
                                            <div className="bg-slate-900/90 p-4 rounded-xl border border-slate-800">
                                                <span className="text-slate-400 block uppercase mb-1">ASN</span>
                                                <span className="font-bold text-purple-300 block truncate text-sm">
                                                    {results.geolocation.asn || 'N/A'}
                                                </span>
                                            </div>
                                            <div className="bg-slate-900/90 p-4 rounded-xl border border-slate-800 flex flex-col justify-center gap-1.5">
                                                {results.geolocation.is_proxy ? (
                                                    <span className="px-2.5 py-1 bg-rose-500/20 text-rose-200 border border-rose-500/40 rounded text-[11px] font-bold text-center uppercase">
                                                        Proxy / VPN Detected
                                                    </span>
                                                ) : (
                                                    <span className="px-2.5 py-1 bg-emerald-500/20 text-emerald-200 border border-emerald-500/40 rounded text-[11px] font-bold text-center uppercase">
                                                        Direct IP
                                                    </span>
                                                )}
                                                {results.geolocation.is_hosting && (
                                                    <span className="px-2.5 py-1 bg-amber-500/20 text-amber-200 border border-amber-500/40 rounded text-[11px] font-bold text-center uppercase">
                                                        Datacenter Range
                                                    </span>
                                                )}
                                            </div>
                                        </div>
                                    </div>
                                )}

                                {/* DOMAIN DNS RECORDS */}
                                {targetType === 'domain' &&
                                    results.dns?.status === 'success' &&
                                    results.dns.records?.length > 0 && (
                                        <div className="p-5 border border-slate-800 rounded-2xl bg-slate-950/80">
                                            <div className="flex items-center justify-between mb-3">
                                                <h2 className="text-base font-bold text-white flex items-center gap-2">
                                                    <Network className="w-4 h-4 text-purple-300" aria-hidden="true" />
                                                    DNS Resolution Records
                                                </h2>
                                                <span className="text-xs font-mono text-slate-400">
                                                    {results.dns.records.length} records
                                                </span>
                                            </div>
                                            <div className="max-h-48 overflow-y-auto space-y-1.5 pr-1 scrollbar-thin scrollbar-thumb-slate-700">
                                                {results.dns.records.map((rec, idx) => (
                                                    <div
                                                        key={idx}
                                                        className="p-2.5 bg-slate-900/90 border border-slate-800 rounded-lg text-xs text-slate-200 font-mono break-all flex justify-between items-center gap-2"
                                                    >
                                                        <span>{rec}</span>
                                                        <button
                                                            type="button"
                                                            onClick={() => copyToClipboard(rec, `dns-rec-${idx}`)}
                                                            aria-label="Copy DNS record"
                                                            className="text-slate-400 hover:text-white shrink-0"
                                                        >
                                                            {copiedKey === `dns-rec-${idx}` ? (
                                                                <Check className="w-3.5 h-3.5 text-emerald-400" />
                                                            ) : (
                                                                <Copy className="w-3.5 h-3.5" />
                                                            )}
                                                        </button>
                                                    </div>
                                                ))}
                                            </div>
                                        </div>
                                    )}

                                {/* DOMAIN SUBDOMAINS */}
                                {targetType === 'domain' && results.subdomains && (
                                    <div className="p-5 border border-slate-800 rounded-2xl bg-slate-950/80">
                                        <div className="flex items-center justify-between mb-3">
                                            <h2 className="text-base font-bold text-white flex items-center gap-2">
                                                <Layers className="w-4 h-4 text-purple-300" aria-hidden="true" />
                                                Subdomain Enumeration
                                            </h2>
                                            <span className="text-xs font-mono text-purple-300 bg-purple-500/10 border border-purple-500/30 px-2 py-0.5 rounded-lg">
                                                {results.subdomains.count} Found
                                            </span>
                                        </div>
                                        <div className="max-h-48 overflow-y-auto space-y-1.5 pr-1 scrollbar-thin scrollbar-thumb-slate-700">
                                            {results.subdomains.subdomains?.map((sub, idx) => (
                                                <div
                                                    key={idx}
                                                    className="p-2.5 bg-slate-900/90 border border-slate-800 rounded-lg text-xs text-slate-200 font-mono truncate flex justify-between items-center gap-2"
                                                >
                                                    <span className="truncate">{sub}</span>
                                                    <button
                                                        type="button"
                                                        onClick={() => copyToClipboard(sub, `sub-${idx}`)}
                                                        aria-label={`Copy ${sub}`}
                                                        className="text-slate-400 hover:text-white shrink-0"
                                                    >
                                                        {copiedKey === `sub-${idx}` ? (
                                                            <Check className="w-3.5 h-3.5 text-emerald-400" />
                                                        ) : (
                                                            <Copy className="w-3.5 h-3.5" />
                                                        )}
                                                    </button>
                                                </div>
                                            ))}
                                        </div>
                                    </div>
                                )}

                                {/* HISTORICAL WAYBACK URLS */}
                                {targetType === 'domain' && results.archived_urls?.status === 'success' && (
                                    <div className="p-5 border border-slate-800 rounded-2xl bg-slate-950/80 md:col-span-2">
                                        <div className="flex items-center justify-between mb-3">
                                            <h2 className="text-base font-bold text-white flex items-center gap-2">
                                                <History className="w-4 h-4 text-purple-300" aria-hidden="true" />
                                                Historical Archive Endpoints (Wayback)
                                            </h2>
                                            <span className="text-xs font-mono text-slate-300">
                                                {results.archived_urls.count} URLs Indexed
                                            </span>
                                        </div>
                                        <div className="max-h-48 overflow-y-auto space-y-1.5 pr-1 scrollbar-thin scrollbar-thumb-slate-700">
                                            {results.archived_urls.urls?.map((url, idx) => (
                                                <a
                                                    key={idx}
                                                    href={url}
                                                    target="_blank"
                                                    rel="noopener noreferrer"
                                                    className="p-2.5 bg-slate-900/90 border border-slate-800 rounded-lg text-xs text-slate-200 font-mono truncate hover:text-purple-300 hover:border-purple-500/40 flex items-center justify-between gap-2 group transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-purple-400"
                                                >
                                                    <span className="truncate">{url}</span>
                                                    <ExternalLink
                                                        className="w-3.5 h-3.5 text-slate-400 group-hover:text-purple-300 shrink-0"
                                                        aria-hidden="true"
                                                    />
                                                </a>
                                            ))}
                                        </div>
                                    </div>
                                )}
                            </div>
                        </motion.div>
                    )}
                </AnimatePresence>
            </div>
        </section>
    );
}
