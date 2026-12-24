import { Palette } from 'lucide-react';

const THEME_OPTIONS = [
  { value: 'dark', label: 'Dark' },
  { value: 'light', label: 'Light' },
  { value: 'colorblind', label: 'Color-blind friendly' },
];

export default function ThemeSelector({
  theme,
  onThemeChange,
  className = '',
}) {
  return (
    <label
      className={`flex min-w-0 items-center gap-2 rounded-lg border border-slate-700/80 bg-slate-900/70 px-2.5 py-2 text-slate-300 ${className}`}
    >
      <Palette className="h-4 w-4 shrink-0 text-blue-300" aria-hidden="true" />
      <span className="sr-only">Color theme</span>
      <select
        aria-label="Color theme"
        value={theme}
        onChange={(event) => onThemeChange(event.target.value)}
        className="min-w-0 flex-1 cursor-pointer bg-transparent text-xs text-slate-100 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-400"
      >
        {THEME_OPTIONS.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </label>
  );
}
