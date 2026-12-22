import { useState } from 'react';
import apiClient from '../utils/apiClient';
import { motion, AnimatePresence } from 'framer-motion';
import {
    Activity,
    Wifi,
    Radio,
    Server,
    Route,
    Globe,
    FileSearch,
    Cpu,
    Calculator,
    ShieldCheck,
    Copy,
    Check,
    ArrowRight,
    AlertCircle,
    Terminal,
    Zap,
    RotateCcw,
} from 'lucide-react';
import LoadingSpinner from './LoadingSpinner';
import { saveActivity } from '../utils/historyManager';

const SUB_TABS = [
    { id: 'ping', label: 'Ping', icon: Wifi, desc: 'ICMP Latency & Host Reachability', example: '1.1.1.1' },
    { id: 'sweep', label: 'Ping Sweep', icon: Radio, desc: 'Subnet Host Discovery Matrix', example: '192.168.1.' },
    { id: 'ports', label: 'Port Scanner', icon: Server, desc: 'TCP Port Audit & Banner Grab', example: 'scanme.nmap.org' },
    { id: 'traceroute', label: 'Traceroute', icon: Route, desc: 'Network Path & Hop Telemetry', example: '8.8.8.8' },
    { id: 'dns', label: 'DNS Lookup', icon: Globe, desc: 'Zone Record Query (A, MX, NS...)', example: 'cloudflare.com' },
    { id: 'whois', label: 'WHOIS Lookup', icon: FileSearch, desc: 'Registrar & Ownership Intel', example: 'github.com' },
    { id: 'mac', label: 'MAC Profiler', icon: Cpu, desc: 'Hardware Vendor & OUI Resolution', example: '00:1A:2B:3C:4D:5E' },
    { id: 'subnet', label: 'Subnet Calc', icon: Calculator, desc: 'CIDR Range & Host Topology', example: '192.168.1.0/24' },
    { id: 'ssl', label: 'SSL Inspector', icon: ShieldCheck, desc: 'TLS Certificate & Validity Audit', example: 'cloudflare.com' },
];

export default function NetworkTool() {
    const [subTab, setSubTab] = useState('ping');
    const [target, setTarget] = useState('');
    const [copiedKey, setCopiedKey] = useState(null);

    // UI State
    const [loadingByTab, setLoadingByTab] = useState({});
    const [resultsByTab, setResultsByTab] = useState({});
    const [errorsByTab, setErrorsByTab] = useState({});
    const loading = Boolean(loadingByTab[subTab]);
    const results = resultsByTab[subTab] || null;
    const error = errorsByTab[subTab] || '';

    // Tool Specific State
    const [baseIp, setBaseIp] = useState('192.168.1.');
    const [startIp, setStartIp] = useState(1);
    const [endIp, setEndIp] = useState(20);
    const [portProfile, setPortProfile] = useState('top10');
    const [macAddress, setMacAddress] = useState('');
    const [cidrInput, setCidrInput] = useState('192.168.1.0/24');

    const currentTabInfo = SUB_TABS.find((t) => t.id === subTab) || SUB_TABS[0];

    const copyToClipboard = (text, key) => {
        if (!text) return;
        const formatted = typeof text === 'object' ? JSON.stringify(text, null, 2) : String(text);
        navigator.clipboard.writeText(formatted);
        setCopiedKey(key);
        setTimeout(() => setCopiedKey(null), 2000);
    };

    const resetCurrentView = () => {
        setResultsByTab((current) => ({ ...current, [subTab]: null }));
        setErrorsByTab((current) => ({ ...current, [subTab]: '' }));
        if (subTab === 'mac') setMacAddress('');
        else if (subTab === 'subnet') setCidrInput('192.168.1.0/24');
        else if (subTab === 'sweep') {
            setBaseIp('192.168.1.');
            setStartIp(1);
            setEndIp(20);
        } else {
            setTarget('');
        }
    };

    const applyExample = () => {
        setErrorsByTab((current) => ({ ...current, [subTab]: '' }));
        if (subTab === 'mac') setMacAddress(currentTabInfo.example);
        else if (subTab === 'subnet') setCidrInput(currentTabInfo.example);
        else if (subTab === 'sweep') setBaseIp(currentTabInfo.example);
        else setTarget(currentTabInfo.example);
    };

    const executeAction = async (endpoint, payload, activityTarget) => {
        const requestTab = subTab;
        setLoadingByTab((current) => ({ ...current, [requestTab]: true }));
        setErrorsByTab((current) => ({ ...current, [requestTab]: '' }));
        try {
            const response = await apiClient.post(`/api/network/${endpoint}`, payload, {
                timeout: 25000,
            });
            setResultsByTab((current) => ({ ...current, [requestTab]: response.data }));
            setErrorsByTab((current) => ({ ...current, [requestTab]: '' }));
            saveActivity({
                module: 'Network',
                action: requestTab.toUpperCase(),
                target: activityTarget,
                summary: 'Diagnostics completed successfully',
                fullResult: response.data,
            });
        } catch (err) {
            if (err.code === 'ECONNABORTED') {
                setErrorsByTab((current) => ({
                    ...current,
                    [requestTab]: 'The scan timed out. The target network may be slow or dropping packets.',
                }));
            } else {
                setErrorsByTab((current) => ({
                    ...current,
                    [requestTab]:
                        err.response?.data?.detail ||
                        err.response?.data?.error ||
                        'Operation failed or backend server is unreachable.',
                }));
            }
        } finally {
            setLoadingByTab((current) => ({ ...current, [requestTab]: false }));
        }
    };

    const isSweepRangeValid =
        baseIp.trim().length > 0 &&
        Number.isInteger(startIp) &&
        Number.isInteger(endIp) &&
        startIp >= 1 &&
        endIp <= 254 &&
        startIp <= endIp;

    const handleSubmit = (e) => {
        e.preventDefault();
        if (loading) return;

        const cleanTarget = target.trim();

        switch (subTab) {
            case 'ping':
                if (cleanTarget) executeAction('ping', { target: cleanTarget }, cleanTarget);
                break;
            case 'sweep':
                if (!isSweepRangeValid) {
                    setErrorsByTab((current) => ({
                        ...current,
                        [subTab]: 'Enter a valid base IP prefix and host range between 1 and 254 (Start ≤ End).',
                    }));
                    return;
                }
                executeAction(
                    'ping-sweep',
                    { base_ip: baseIp.trim(), start: startIp, end: endIp },
                    `${baseIp.trim()}${startIp}-${endIp}`
                );
                break;
            case 'ports': {
                if (!cleanTarget) return;
                const ports =
                    portProfile === 'top10'
                        ? [21, 22, 23, 25, 53, 80, 110, 443, 3389, 8080]
                        : portProfile === 'web'
                          ? [80, 443, 8000, 8080, 8443]
                          : Array.from({ length: 1024 }, (_, i) => i + 1);
                executeAction('scan-ports', { target: cleanTarget, ports }, cleanTarget);
                break;
            }
            case 'traceroute':
                if (cleanTarget) executeAction('traceroute', { target: cleanTarget }, cleanTarget);
                break;
            case 'dns':
                if (cleanTarget) executeAction('dns-lookup', { target: cleanTarget }, cleanTarget);
                break;
            case 'whois':
                if (cleanTarget) executeAction('whois', { target: cleanTarget }, cleanTarget);
                break;
            case 'mac': {
                const cleanMac = macAddress.trim();
                if (cleanMac) executeAction('mac-lookup', { mac: cleanMac }, cleanMac);
                break;
            }
            case 'subnet': {
                const cleanCidr = cidrInput.trim();
                if (cleanCidr) executeAction('subnet-calc', { cidr: cleanCidr }, cleanCidr);
                break;
            }
            case 'ssl':
                if (cleanTarget) executeAction('ssl-check', { target: cleanTarget }, cleanTarget);
                break;
            default:
                break;
        }
    };

    const isSubmitDisabled = () => {
        if (loading) return true;
        if (subTab === 'sweep') return !isSweepRangeValid;
        if (subTab === 'mac') return !macAddress.trim();
        if (subTab === 'subnet') return !cidrInput.trim();
        return !target.trim();
    };

    const buttonLabels = {
        ping: { idle: 'Send Probe', busy: 'Pinging...', icon: Zap },
        sweep: { idle: 'Launch Sweep', busy: 'Sweeping...', icon: Radio },
        ports: { idle: 'Audit Ports', busy: 'Scanning...', icon: Server },
        traceroute: { idle: 'Map Hops', busy: 'Tracing...', icon: Route },
        dns: { idle: 'Query Records', busy: 'Resolving...', icon: Globe },
        whois: { idle: 'Lookup WHOIS', busy: 'Querying...', icon: FileSearch },
        mac: { idle: 'Resolve Vendor', busy: 'Resolving...', icon: Cpu },
        subnet: { idle: 'Compute CIDR', busy: 'Calculating...', icon: Calculator },
        ssl: { idle: 'Audit TLS Cert', busy: 'Inspecting...', icon: ShieldCheck },
    };

    const ActiveBtnIcon = buttonLabels[subTab].icon;

    return (
        <section
            aria-labelledby="network-tool-heading"
            className="w-full bg-slate-900/70 backdrop-blur-2xl border border-slate-700/70 rounded-2xl shadow-[0_24px_80px_rgba(0,0,0,0.55)] p-5 sm:p-7 text-slate-100 relative overflow-hidden"
        >
            {/* Ambient Glow & Subtle Dot Pattern */}
            <div
                aria-hidden="true"
                className="pointer-events-none absolute inset-0 bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:24px_24px] opacity-25"
            />
            <div
                aria-hidden="true"
                className="pointer-events-none absolute -top-24 -right-24 w-80 h-80 bg-cyan-500/10 rounded-full blur-[100px]"
            />
            <div
                aria-hidden="true"
                className="pointer-events-none absolute -bottom-24 -left-24 w-72 h-72 bg-blue-600/10 rounded-full blur-[100px]"
            />

            {/* Header */}
            <header className="relative z-10 flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-5 mb-6 border-b border-slate-800/80">
                <div className="flex items-center gap-3.5">
                    <div className="w-11 h-11 rounded-xl bg-gradient-to-br from-blue-500/20 to-cyan-400/20 border border-cyan-400/30 flex items-center justify-center shadow-[0_0_24px_rgba(34,211,238,0.18)] shrink-0">
                        <Activity className="w-5 h-5 text-cyan-300" aria-hidden="true" />
                    </div>
                    <div>
                        <h1
                            id="network-tool-heading"
                            className="text-xl sm:text-2xl font-bold text-white tracking-tight"
                        >
                            Network Diagnostics
                        </h1>
                        <p className="text-sm text-slate-300 mt-0.5">
                            Passive discovery, active routing probes, and infrastructure telemetry.
                        </p>
                    </div>
                </div>

                <div className="flex items-center gap-2 self-start sm:self-auto bg-slate-950/80 px-3 py-1.5 rounded-full border border-slate-700/80 text-xs font-mono text-emerald-300">
                    <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" aria-hidden="true" />
                    <span>{loading ? 'PROBE ACTIVE' : 'ENGINE READY'}</span>
                </div>
            </header>

            {/* Sub-Navigation Tabs */}
            <nav aria-label="Network diagnostic tools" className="relative z-10 mb-5">
                <div
                    role="tablist"
                    aria-label="Select a diagnostic module"
                    className="flex gap-2 overflow-x-auto pb-2 scrollbar-thin scrollbar-thumb-slate-700 scrollbar-track-transparent"
                >
                    {SUB_TABS.map((tab) => {
                        const Icon = tab.icon;
                        const isActive = subTab === tab.id;
                        return (
                            <button
                                key={tab.id}
                                type="button"
                                role="tab"
                                aria-selected={isActive}
                                aria-controls={`panel-${tab.id}`}
                                onClick={() => setSubTab(tab.id)}
                                className={`flex items-center gap-2 px-3.5 py-2 rounded-xl text-xs sm:text-sm font-medium whitespace-nowrap transition-all border focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                                    isActive
                                        ? 'bg-gradient-to-r from-blue-600/25 to-cyan-500/20 text-cyan-200 border-cyan-400/50 shadow-[0_0_20px_rgba(34,211,238,0.18)]'
                                        : 'bg-slate-950/60 text-slate-300 border-slate-800 hover:bg-slate-800/70 hover:text-white hover:border-slate-700'
                                }`}
                            >
                                <Icon
                                    className={`w-4 h-4 ${isActive ? 'text-cyan-300' : 'text-slate-400'}`}
                                    aria-hidden="true"
                                />
                                <span>{tab.label}</span>
                            </button>
                        );
                    })}
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 mt-1.5 px-1 text-xs text-slate-300">
                    <span className="inline-flex items-center gap-1.5 font-mono">
                        <Terminal className="w-3.5 h-3.5 text-cyan-300" aria-hidden="true" />
                        <span>{currentTabInfo.desc}</span>
                    </span>
                    <button
                        type="button"
                        onClick={applyExample}
                        className="text-cyan-300 hover:text-cyan-200 hover:underline underline-offset-2 font-mono focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 rounded px-1"
                    >
                        Use example: {currentTabInfo.example}
                    </button>
                </div>
            </nav>

            {/* Input Panel */}
            <div
                id={`panel-${subTab}`}
                role="tabpanel"
                className="relative z-10 bg-slate-950/70 border border-slate-800 rounded-2xl p-5 mb-6"
            >
                <form onSubmit={handleSubmit} className="space-y-4">
                    {/* SWEEP */}
                    {subTab === 'sweep' && (
                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
                            <div>
                                <label
                                    htmlFor="sweep-base-ip"
                                    className="block text-xs font-medium text-slate-200 mb-1.5"
                                >
                                    Base subnet prefix
                                </label>
                                <input
                                    id="sweep-base-ip"
                                    type="text"
                                    value={baseIp}
                                    onChange={(e) => setBaseIp(e.target.value)}
                                    placeholder="192.168.1."
                                    className="w-full px-3.5 py-2.5 bg-slate-900/90 border border-slate-700 rounded-xl text-white font-mono text-sm placeholder-slate-400 focus:border-cyan-400 focus:ring-2 focus:ring-cyan-500/30 focus:outline-none"
                                    required
                                />
                            </div>
                            <div>
                                <label
                                    htmlFor="sweep-start"
                                    className="block text-xs font-medium text-slate-200 mb-1.5"
                                >
                                    Start host (1–254)
                                </label>
                                <input
                                    id="sweep-start"
                                    type="number"
                                    min={1}
                                    max={254}
                                    value={startIp}
                                    onChange={(e) => setStartIp(Number(e.target.value))}
                                    className="w-full px-3.5 py-2.5 bg-slate-900/90 border border-slate-700 rounded-xl text-white font-mono text-sm focus:border-cyan-400 focus:ring-2 focus:ring-cyan-500/30 focus:outline-none"
                                    required
                                />
                            </div>
                            <div>
                                <label
                                    htmlFor="sweep-end"
                                    className="block text-xs font-medium text-slate-200 mb-1.5"
                                >
                                    End host (1–254)
                                </label>
                                <input
                                    id="sweep-end"
                                    type="number"
                                    min={1}
                                    max={254}
                                    value={endIp}
                                    onChange={(e) => setEndIp(Number(e.target.value))}
                                    className="w-full px-3.5 py-2.5 bg-slate-900/90 border border-slate-700 rounded-xl text-white font-mono text-sm focus:border-cyan-400 focus:ring-2 focus:ring-cyan-500/30 focus:outline-none"
                                    required
                                />
                            </div>
                        </div>
                    )}

                    {/* PORTS */}
                    {subTab === 'ports' && (
                        <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5">
                            <div className="md:col-span-7">
                                <label
                                    htmlFor="ports-target"
                                    className="block text-xs font-medium text-slate-200 mb-1.5"
                                >
                                    Target IP or domain
                                </label>
                                <input
                                    id="ports-target"
                                    type="text"
                                    value={target}
                                    onChange={(e) => setTarget(e.target.value)}
                                    placeholder="192.168.1.1 or scanme.nmap.org"
                                    className="w-full px-3.5 py-2.5 bg-slate-900/90 border border-slate-700 rounded-xl text-white font-mono text-sm placeholder-slate-400 focus:border-cyan-400 focus:ring-2 focus:ring-cyan-500/30 focus:outline-none"
                                    required
                                />
                            </div>
                            <div className="md:col-span-5">
                                <label
                                    htmlFor="ports-profile"
                                    className="block text-xs font-medium text-slate-200 mb-1.5"
                                >
                                    Scan profile
                                </label>
                                <select
                                    id="ports-profile"
                                    value={portProfile}
                                    onChange={(e) => setPortProfile(e.target.value)}
                                    className="w-full px-3.5 py-2.5 bg-slate-900/90 border border-slate-700 rounded-xl text-white font-mono text-sm focus:border-cyan-400 focus:ring-2 focus:ring-cyan-500/30 focus:outline-none cursor-pointer"
                                >
                                    <option value="top10">Top 10 Essential Ports</option>
                                    <option value="web">Web Services (80, 443, 8000, 8080, 8443)</option>
                                    <option value="range1024">Well-Known Range (1–1024)</option>
                                </select>
                            </div>
                        </div>
                    )}

                    {/* SINGLE-INPUT MODULES */}
                    {subTab !== 'sweep' && subTab !== 'ports' && (
                        <div>
                            <label
                                htmlFor={`input-${subTab}`}
                                className="block text-xs font-medium text-slate-200 mb-1.5"
                            >
                                {subTab === 'mac'
                                    ? 'Hardware MAC address'
                                    : subTab === 'subnet'
                                      ? 'CIDR network prefix'
                                      : 'Target host, IP, or domain'}
                            </label>
                            <div className="relative">
                                <div className="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none">
                                    <currentTabInfo.icon className="w-4 h-4 text-slate-400" aria-hidden="true" />
                                </div>
                                <input
                                    id={`input-${subTab}`}
                                    type="text"
                                    value={
                                        subTab === 'mac'
                                            ? macAddress
                                            : subTab === 'subnet'
                                              ? cidrInput
                                              : target
                                    }
                                    onChange={(e) => {
                                        if (subTab === 'mac') setMacAddress(e.target.value);
                                        else if (subTab === 'subnet') setCidrInput(e.target.value);
                                        else setTarget(e.target.value);
                                    }}
                                    placeholder={`e.g., ${currentTabInfo.example}`}
                                    aria-describedby={`hint-${subTab}`}
                                    className="w-full pl-10 pr-4 py-2.5 bg-slate-900/90 border border-slate-700 rounded-xl text-white font-mono text-sm placeholder-slate-400 focus:border-cyan-400 focus:ring-2 focus:ring-cyan-500/30 focus:outline-none"
                                    required
                                />
                            </div>
                            <p id={`hint-${subTab}`} className="mt-1 text-xs text-slate-400">
                                Press Enter or click the button to run.
                            </p>
                        </div>
                    )}

                    {/* Action Row */}
                    <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5 pt-1">
                        <button
                            type="submit"
                            disabled={isSubmitDisabled()}
                            className="flex-1 sm:flex-none px-6 py-2.5 bg-gradient-to-r from-blue-600 to-cyan-500 hover:from-blue-500 hover:to-cyan-400 text-white font-semibold rounded-xl shadow-[0_8px_24px_rgba(14,165,233,0.25)] disabled:opacity-50 disabled:cursor-not-allowed disabled:shadow-none focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300 transition-all flex items-center justify-center gap-2 text-sm"
                        >
                            <ActiveBtnIcon className="w-4 h-4" aria-hidden="true" />
                            <span>{loading ? buttonLabels[subTab].busy : buttonLabels[subTab].idle}</span>
                        </button>

                        <button
                            type="button"
                            onClick={resetCurrentView}
                            disabled={loading}
                            className="px-4 py-2.5 bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 rounded-xl text-sm inline-flex items-center justify-center gap-2 transition-colors disabled:opacity-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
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
                                    Diagnostic error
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
                        >
                            <LoadingSpinner
                                text="Executing diagnostics probe & correlating telemetry..."
                                color="#22d3ee"
                            />
                        </motion.div>
                    )}

                    {results && !loading && (
                        <motion.div
                            key="results"
                            initial={{ opacity: 0, y: 12 }}
                            animate={{ opacity: 1, y: 0 }}
                            transition={{ duration: 0.22 }}
                            className="space-y-4"
                        >
                            {/* Global Result Action Bar */}
                            <div className="flex items-center justify-between px-1">
                                <span className="text-xs font-mono text-emerald-300 inline-flex items-center gap-1.5">
                                    <span className="w-2 h-2 rounded-full bg-emerald-400" aria-hidden="true" />
                                    Scan completed
                                </span>
                                <button
                                    type="button"
                                    onClick={() => copyToClipboard(results, 'raw-json')}
                                    className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-300 hover:text-white bg-slate-900 hover:bg-slate-800 border border-slate-700 rounded-lg px-2.5 py-1 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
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

                            {/* 1. Ping Result */}
                            {subTab === 'ping' && results.status && (
                                <div className="bg-slate-950/80 p-5 sm:p-6 rounded-2xl border border-slate-800">
                                    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4 mb-5">
                                        <div className="flex items-center gap-3">
                                            <span
                                                className={`w-3 h-3 rounded-full ${
                                                    results.status === 'up'
                                                        ? 'bg-emerald-400 shadow-[0_0_12px_rgba(52,211,153,0.8)]'
                                                        : 'bg-rose-500 shadow-[0_0_12px_rgba(244,63,94,0.8)]'
                                                }`}
                                                aria-hidden="true"
                                            />
                                            <div>
                                                <span className="text-xs text-slate-400 font-mono uppercase block">
                                                    Target host
                                                </span>
                                                <h2 className="text-lg font-bold text-white font-mono">
                                                    {results.host}
                                                </h2>
                                            </div>
                                        </div>
                                        <span
                                            className={`px-3 py-1 text-xs font-mono font-bold rounded-full border ${
                                                results.status === 'up'
                                                    ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                                                    : 'bg-rose-500/10 text-rose-300 border-rose-500/30'
                                            }`}
                                        >
                                            {results.status === 'up' ? 'HOST ONLINE' : 'HOST UNREACHABLE'}
                                        </span>
                                    </div>

                                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                                        <div className="p-4 bg-slate-900/90 rounded-xl border border-slate-800">
                                            <span className="block text-xs font-mono text-slate-400 uppercase mb-1">
                                                Status verdict
                                            </span>
                                            <span
                                                className={`text-lg font-bold ${
                                                    results.status === 'up' ? 'text-emerald-300' : 'text-rose-300'
                                                }`}
                                            >
                                                {results.status.toUpperCase()}
                                            </span>
                                        </div>
                                        <div className="p-4 bg-slate-900/90 rounded-xl border border-slate-800">
                                            <span className="block text-xs font-mono text-slate-400 uppercase mb-1">
                                                Round-trip latency (RTT)
                                            </span>
                                            <span className="text-lg font-mono font-bold text-cyan-300">
                                                {results.rtt || 'Timeout'}
                                            </span>
                                        </div>
                                    </div>
                                </div>
                            )}

                            {/* 2. Sweep Result */}
                            {subTab === 'sweep' && results.active_hosts && (
                                <div className="bg-slate-950/80 p-5 sm:p-6 rounded-2xl border border-slate-800">
                                    <div className="flex items-center justify-between border-b border-slate-800 pb-4 mb-4">
                                        <div>
                                            <h2 className="text-lg font-bold text-white">Subnet Discovery Matrix</h2>
                                            <p className="text-xs text-slate-400 font-mono">
                                                {results.active_hosts.length} responsive host(s)
                                            </p>
                                        </div>
                                        <span className="px-2.5 py-1 bg-cyan-500/10 text-cyan-300 border border-cyan-500/30 text-xs font-mono rounded-lg">
                                            {results.active_hosts.length} ONLINE
                                        </span>
                                    </div>
                                    <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-3">
                                        {results.active_hosts.map((host, idx) => (
                                            <div
                                                key={idx}
                                                className="flex items-center justify-between p-3 bg-slate-900/90 rounded-xl border border-slate-800 hover:border-slate-600 transition-colors"
                                            >
                                                <div className="flex items-center gap-2.5">
                                                    <span
                                                        className="w-2 h-2 bg-emerald-400 rounded-full shadow-[0_0_8px_rgba(52,211,153,0.6)]"
                                                        aria-hidden="true"
                                                    />
                                                    <span className="font-mono text-sm text-slate-100 font-semibold">
                                                        {host.host}
                                                    </span>
                                                </div>
                                                <button
                                                    type="button"
                                                    onClick={() => copyToClipboard(host.host, `host-${idx}`)}
                                                    aria-label={`Copy ${host.host}`}
                                                    className="p-1.5 text-slate-400 hover:text-white rounded-lg hover:bg-slate-800 transition-colors"
                                                >
                                                    {copiedKey === `host-${idx}` ? (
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

                            {/* 3. Port Scan Result */}
                            {subTab === 'ports' && results.open_ports && (
                                <div className="bg-slate-950/80 p-5 sm:p-6 rounded-2xl border border-slate-800">
                                    <div className="flex items-center justify-between border-b border-slate-800 pb-4 mb-5">
                                        <div>
                                            <h2 className="text-lg font-bold text-white">TCP Port Audit Report</h2>
                                            <p className="text-xs text-slate-400 font-mono">
                                                {results.open_ports.length} open port(s) discovered
                                            </p>
                                        </div>
                                        <span className="px-2.5 py-1 bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 text-xs font-mono rounded-lg">
                                            AUDIT COMPLETE
                                        </span>
                                    </div>
                                    {results.open_ports.length === 0 ? (
                                        <p className="text-center py-8 text-slate-400 font-mono text-sm">
                                            No open ports identified within the selected scan profile.
                                        </p>
                                    ) : (
                                        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3.5">
                                            {results.open_ports.map((port, idx) => (
                                                <div
                                                    key={idx}
                                                    className="p-4 bg-slate-900/90 rounded-xl border border-slate-800 hover:border-slate-600 transition-colors flex flex-col justify-between"
                                                >
                                                    <div className="flex justify-between items-start mb-2">
                                                        <div>
                                                            <span className="font-mono font-bold text-cyan-300 text-base">
                                                                Port {port.port}
                                                            </span>
                                                            <span className="block text-xs font-mono uppercase text-slate-400">
                                                                {port.service || 'Unknown service'}
                                                            </span>
                                                        </div>
                                                        <span className="text-[11px] px-2 py-0.5 bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 font-mono font-bold rounded">
                                                            OPEN
                                                        </span>
                                                    </div>
                                                    {port.banner && (
                                                        <div className="mt-2 pt-2 border-t border-slate-800">
                                                            <span className="text-[11px] text-slate-400 font-mono uppercase block mb-0.5">
                                                                Banner
                                                            </span>
                                                            <span className="text-xs text-slate-200 font-mono break-all bg-slate-950/70 p-2 rounded-lg block">
                                                                {port.banner}
                                                            </span>
                                                        </div>
                                                    )}
                                                </div>
                                            ))}
                                        </div>
                                    )}
                                </div>
                            )}

                            {/* 4. Traceroute Result */}
                            {subTab === 'traceroute' && results.hops && (
                                <div className="bg-slate-950/80 p-5 sm:p-6 rounded-2xl border border-slate-800">
                                    <div className="flex items-center justify-between border-b border-slate-800 pb-4 mb-4">
                                        <h2 className="text-lg font-bold text-white">Network Path Telemetry</h2>
                                        <span className="text-xs font-mono text-slate-300">
                                            {results.hops.length} Hops
                                        </span>
                                    </div>
                                    <div className="space-y-2 font-mono text-xs max-h-80 overflow-y-auto pr-1 scrollbar-thin scrollbar-thumb-slate-700">
                                        {results.hops.map((hop, idx) => (
                                            <div
                                                key={idx}
                                                className="flex items-center gap-3 p-3 bg-slate-900/90 rounded-xl border border-slate-800"
                                            >
                                                <span className="px-2 py-0.5 bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 font-bold rounded shrink-0">
                                                    #{idx + 1}
                                                </span>
                                                <span className="text-slate-200 break-all">{hop}</span>
                                            </div>
                                        ))}
                                    </div>
                                </div>
                            )}

                            {/* 5. DNS Result */}
                            {subTab === 'dns' && results.records && (
                                <div className="bg-slate-950/80 p-5 sm:p-6 rounded-2xl border border-slate-800">
                                    <div className="flex items-center justify-between border-b border-slate-800 pb-4 mb-5">
                                        <h2 className="text-lg font-bold text-white">DNS Zone Records</h2>
                                        <span className="text-xs font-mono text-cyan-300 bg-cyan-500/10 border border-cyan-500/30 px-2.5 py-1 rounded-lg">
                                            RESOLVED
                                        </span>
                                    </div>
                                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                                        {Object.entries(results.records).map(([type, values]) => (
                                            <div
                                                key={type}
                                                className="p-4 bg-slate-900/90 rounded-xl border border-slate-800"
                                            >
                                                <div className="flex items-center justify-between mb-2.5 border-b border-slate-800 pb-2">
                                                    <span className="text-xs font-bold text-cyan-300 font-mono">
                                                        TYPE {type}
                                                    </span>
                                                    <span className="text-xs text-slate-400 font-mono">
                                                        {values.length} record(s)
                                                    </span>
                                                </div>
                                                {values.length > 0 ? (
                                                    <ul className="space-y-1.5">
                                                        {values.map((v, i) => (
                                                            <li
                                                                key={i}
                                                                className="font-mono text-xs text-slate-200 break-all flex items-center justify-between gap-2 bg-slate-950/70 p-2 rounded-lg border border-slate-800"
                                                            >
                                                                <span>{v}</span>
                                                                <button
                                                                    type="button"
                                                                    onClick={() =>
                                                                        copyToClipboard(v, `dns-${type}-${i}`)
                                                                    }
                                                                    aria-label={`Copy ${type} record`}
                                                                    className="text-slate-400 hover:text-white shrink-0"
                                                                >
                                                                    {copiedKey === `dns-${type}-${i}` ? (
                                                                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                                                                    ) : (
                                                                        <Copy className="w-3.5 h-3.5" />
                                                                    )}
                                                                </button>
                                                            </li>
                                                        ))}
                                                    </ul>
                                                ) : (
                                                    <span className="text-xs text-slate-400 italic font-mono">
                                                        No {type} records configured
                                                    </span>
                                                )}
                                            </div>
                                        ))}
                                    </div>
                                </div>
                            )}

                            {/* 6. WHOIS Result */}
                            {subTab === 'whois' && (
                                <div className="bg-slate-950/80 p-5 sm:p-6 rounded-2xl border border-slate-800">
                                    <h2 className="text-lg font-bold text-white mb-4 flex items-center gap-2">
                                        <FileSearch className="w-5 h-5 text-cyan-300" aria-hidden="true" />
                                        WHOIS Registration Dossier
                                    </h2>
                                    {results.error ? (
                                        <p className="text-rose-200 bg-rose-950/35 p-4 rounded-xl border border-rose-500/40 font-mono text-sm">
                                            {results.error}
                                        </p>
                                    ) : (
                                        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                                            <div className="space-y-3.5">
                                                <div className="p-4 bg-slate-900/90 rounded-xl border border-slate-800">
                                                    <span className="text-xs font-mono text-slate-400 uppercase block mb-1">
                                                        Registrar
                                                    </span>
                                                    <span className="text-white font-semibold">
                                                        {results.registrar || 'N/A'}
                                                    </span>
                                                </div>
                                                <div className="grid grid-cols-2 gap-3.5">
                                                    <div className="p-4 bg-slate-900/90 rounded-xl border border-slate-800">
                                                        <span className="text-xs font-mono text-slate-400 uppercase block mb-1">
                                                            Created
                                                        </span>
                                                        <span className="text-emerald-300 font-mono text-sm">
                                                            {results.creation_date || 'N/A'}
                                                        </span>
                                                    </div>
                                                    <div className="p-4 bg-slate-900/90 rounded-xl border border-slate-800">
                                                        <span className="text-xs font-mono text-slate-400 uppercase block mb-1">
                                                            Expires
                                                        </span>
                                                        <span className="text-rose-300 font-mono text-sm">
                                                            {results.expiration_date || 'N/A'}
                                                        </span>
                                                    </div>
                                                </div>
                                            </div>
                                            <div className="p-4 bg-slate-900/90 rounded-xl border border-slate-800">
                                                <span className="text-xs font-mono text-slate-400 uppercase block mb-3">
                                                    Authoritative Name Servers
                                                </span>
                                                {results.name_servers?.length > 0 ? (
                                                    <ul className="space-y-2">
                                                        {results.name_servers.map((ns, idx) => (
                                                            <li
                                                                key={idx}
                                                                className="text-slate-200 font-mono text-xs flex items-center gap-2 bg-slate-950/70 p-2 rounded-lg border border-slate-800"
                                                            >
                                                                <ArrowRight
                                                                    className="w-3.5 h-3.5 text-cyan-300 shrink-0"
                                                                    aria-hidden="true"
                                                                />
                                                                <span>{ns}</span>
                                                            </li>
                                                        ))}
                                                    </ul>
                                                ) : (
                                                    <span className="text-slate-400 italic text-xs font-mono">
                                                        No name servers found
                                                    </span>
                                                )}
                                            </div>
                                        </div>
                                    )}
                                </div>
                            )}

                            {/* 7. MAC Result */}
                            {subTab === 'mac' && (
                                <div className="bg-slate-950/80 p-5 sm:p-6 rounded-2xl border border-slate-800">
                                    <h2 className="text-lg font-bold text-white mb-4 flex items-center gap-2">
                                        <Cpu className="w-5 h-5 text-cyan-300" aria-hidden="true" />
                                        OUI Hardware Profile
                                    </h2>
                                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                                        <div className="p-4 bg-slate-900/90 rounded-xl border border-slate-800">
                                            <span className="text-xs font-mono text-slate-400 uppercase block mb-1">
                                                MAC Address
                                            </span>
                                            <span className="text-white font-mono text-lg font-bold">
                                                {results.mac}
                                            </span>
                                        </div>
                                        <div className="p-4 bg-slate-900/90 rounded-xl border border-slate-800">
                                            <span className="text-xs font-mono text-slate-400 uppercase block mb-1">
                                                Resolved Vendor
                                            </span>
                                            <span
                                                className={`font-semibold text-lg ${
                                                    results.status === 'success'
                                                        ? 'text-emerald-300'
                                                        : 'text-amber-300'
                                                }`}
                                            >
                                                {results.vendor}
                                            </span>
                                        </div>
                                    </div>
                                </div>
                            )}

                            {/* 8. Subnet Calc Result */}
                            {subTab === 'subnet' && (
                                <div className="bg-slate-950/80 p-5 sm:p-6 rounded-2xl border border-slate-800">
                                    <h2 className="text-lg font-bold text-white mb-5 flex items-center gap-2">
                                        <Calculator className="w-5 h-5 text-cyan-300" aria-hidden="true" />
                                        Subnet CIDR Topology
                                    </h2>
                                    {results.error ? (
                                        <p className="text-rose-200 bg-rose-950/35 p-4 rounded-xl border border-rose-500/40 font-mono text-sm">
                                            Invalid Subnet CIDR format. Use a prefix such as 192.168.1.0/24.
                                        </p>
                                    ) : (
                                        <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
                                            <div className="p-4 bg-slate-900/90 rounded-xl border border-slate-800">
                                                <span className="text-xs font-mono text-slate-400 uppercase block mb-1">
                                                    Network ID
                                                </span>
                                                <span className="text-cyan-300 font-mono text-lg font-bold">
                                                    {results.network_address}
                                                </span>
                                            </div>
                                            <div className="p-4 bg-slate-900/90 rounded-xl border border-slate-800">
                                                <span className="text-xs font-mono text-slate-400 uppercase block mb-1">
                                                    Subnet Mask
                                                </span>
                                                <span className="text-white font-mono text-lg font-bold">
                                                    {results.netmask}
                                                </span>
                                            </div>
                                            <div className="p-4 bg-slate-900/90 rounded-xl border border-slate-800">
                                                <span className="text-xs font-mono text-slate-400 uppercase block mb-1">
                                                    Broadcast ID
                                                </span>
                                                <span className="text-indigo-300 font-mono text-lg font-bold">
                                                    {results.broadcast_address}
                                                </span>
                                            </div>
                                            <div className="md:col-span-2 p-4 bg-slate-900/90 rounded-xl border border-slate-800">
                                                <span className="text-xs font-mono text-slate-400 uppercase block mb-2">
                                                    Usable Host Scope
                                                </span>
                                                <span className="text-emerald-300 font-mono text-base font-bold bg-slate-950/80 p-2.5 rounded-lg border border-slate-800 block">
                                                    {results.usable_range}
                                                </span>
                                            </div>
                                            <div className="p-4 bg-slate-900/90 rounded-xl border border-slate-800 flex flex-col justify-center">
                                                <span className="text-xs font-mono text-slate-400 uppercase block mb-1">
                                                    Host Capacity
                                                </span>
                                                <span className="text-white font-mono font-bold text-2xl">
                                                    {results.total_hosts?.toLocaleString()}
                                                </span>
                                            </div>
                                        </div>
                                    )}
                                </div>
                            )}

                            {/* 9. SSL Inspector Result */}
                            {subTab === 'ssl' && (
                                <div className="bg-slate-950/80 p-5 sm:p-6 rounded-2xl border border-slate-800">
                                    <h2 className="text-lg font-bold text-white mb-4 flex items-center gap-2">
                                        <ShieldCheck className="w-5 h-5 text-cyan-300" aria-hidden="true" />
                                        TLS/SSL Certificate Audit
                                    </h2>
                                    {results.error ? (
                                        <p className="text-rose-200 bg-rose-950/35 p-4 rounded-xl border border-rose-500/40 font-mono text-sm">
                                            {results.error}
                                        </p>
                                    ) : (
                                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                                            <div className="p-4 bg-slate-900/90 rounded-xl border border-slate-800">
                                                <span className="text-xs font-mono text-slate-400 uppercase block mb-1">
                                                    Domain Target
                                                </span>
                                                <span className="text-white font-mono font-bold">
                                                    {results.domain}
                                                </span>
                                            </div>
                                            <div className="p-4 bg-slate-900/90 rounded-xl border border-slate-800">
                                                <span className="text-xs font-mono text-slate-400 uppercase block mb-1">
                                                    Certificate Authority
                                                </span>
                                                <span className="text-cyan-300 font-semibold">{results.issuer}</span>
                                            </div>
                                            <div className="p-4 bg-slate-900/90 rounded-xl border border-slate-800">
                                                <span className="text-xs font-mono text-slate-400 uppercase block mb-1">
                                                    Expiry Date
                                                </span>
                                                <span className="text-white font-mono">{results.expiry}</span>
                                            </div>
                                            <div className="p-4 bg-slate-900/90 rounded-xl border border-slate-800 flex items-center justify-between gap-3">
                                                <div>
                                                    <span className="text-xs font-mono text-slate-400 uppercase block mb-1">
                                                        Validity
                                                    </span>
                                                    <span
                                                        className={`text-xl font-bold font-mono ${
                                                            results.valid ? 'text-emerald-300' : 'text-rose-300'
                                                        }`}
                                                    >
                                                        {results.days_left} Days Left
                                                    </span>
                                                </div>
                                                <div
                                                    className={`p-2.5 rounded-xl border ${
                                                        results.valid
                                                            ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                                                            : 'bg-rose-500/10 border-rose-500/30 text-rose-300'
                                                    }`}
                                                >
                                                    <ShieldCheck className="w-6 h-6" aria-hidden="true" />
                                                </div>
                                            </div>
                                        </div>
                                    )}
                                </div>
                            )}
                        </motion.div>
                    )}
                </AnimatePresence>
            </div>
        </section>
    );
}
