import { useEffect, useMemo, useState } from 'react';
import { Pencil, Plus, Search, SlidersHorizontal, Trash2, X } from 'lucide-react';
import { isValidRegexPattern } from '../lib/detectionEngine';
import type {
  DetectionRule,
  RuleAutoAction,
  ThreatCategory,
  ThreatSeverity,
} from '../types/security';
import {
  AUTO_ACTION_LABELS,
  CATEGORY_LABELS,
  VALIDATION,
} from '../types/security';
import { SeverityText } from './StatusText';

interface RulesViewProps {
  rules: DetectionRule[];
  onSaveRule: (
    input: {
      name: string;
      description: string;
      category: ThreatCategory;
      severity: ThreatSeverity;
      pattern: string;
      threshold: number;
      windowSeconds: number;
      autoAction: RuleAutoAction;
      mitreId: string;
      enabled: boolean;
    },
    existingId?: string
  ) => Promise<void>;
  onToggleRule: (rule: DetectionRule, enabled: boolean) => Promise<void>;
  onDeleteRule: (ruleId: string) => Promise<void>;
  modalOpen: boolean;
  onSetModalOpen: (open: boolean) => void;
}

export function RulesView({
  rules,
  onSaveRule,
  onToggleRule,
  onDeleteRule,
  modalOpen,
  onSetModalOpen,
}: RulesViewProps) {
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<'all' | ThreatCategory>('all');
  const [editingRule, setEditingRule] = useState<DetectionRule | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  // Form state
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [category, setCategory] = useState<ThreatCategory>('brute_force');
  const [severity, setSeverity] = useState<ThreatSeverity>('high');
  const [pattern, setPattern] = useState('');
  const [threshold, setThreshold] = useState('3');
  const [windowSeconds, setWindowSeconds] = useState('60');
  const [autoAction, setAutoAction] = useState<RuleAutoAction>('block_ip');
  const [mitreId, setMitreId] = useState('T1110');
  const [enabled, setEnabled] = useState(true);
  const [sampleTestLine, setSampleTestLine] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [isSaving, setIsSaving] = useState(false);

  useEffect(() => {
    if (!modalOpen) {
      setEditingRule(null);
      setName('');
      setDescription('');
      setCategory('brute_force');
      setSeverity('high');
      setPattern('');
      setThreshold('3');
      setWindowSeconds('60');
      setAutoAction('block_ip');
      setMitreId('T1110');
      setEnabled(true);
      setSampleTestLine('');
      setFormError(null);
    }
  }, [modalOpen]);

  const openCreate = () => {
    setEditingRule(null);
    setName('');
    setDescription('');
    setCategory('brute_force');
    setSeverity('high');
    setPattern('Failed password for|Invalid user');
    setThreshold('3');
    setWindowSeconds('60');
    setAutoAction('block_ip');
    setMitreId('T1110');
    setEnabled(true);
    setSampleTestLine('');
    setFormError(null);
    onSetModalOpen(true);
  };

  const openEdit = (rule: DetectionRule) => {
    setEditingRule(rule);
    setName(rule.name);
    setDescription(rule.description);
    setCategory(rule.category);
    setSeverity(rule.severity);
    setPattern(rule.pattern);
    setThreshold(String(rule.threshold));
    setWindowSeconds(String(rule.windowSeconds));
    setAutoAction(rule.autoAction);
    setMitreId(rule.mitreId);
    setEnabled(rule.enabled);
    setSampleTestLine('');
    setFormError(null);
    onSetModalOpen(true);
  };

  const regexIsValid = isValidRegexPattern(pattern);
  const testMatches = useMemo(() => {
    if (!sampleTestLine.trim() || !regexIsValid) return null;
    try {
      return new RegExp(pattern, 'i').test(sampleTestLine);
    } catch {
      return null;
    }
  }, [sampleTestLine, pattern, regexIsValid]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);

    if (name.trim().length < VALIDATION.RULE_NAME_MIN) {
      setFormError('Rule name must be at least 2 characters.');
      return;
    }
    if (description.trim().length < VALIDATION.RULE_DESC_MIN) {
      setFormError('Description must be at least 3 characters.');
      return;
    }
    if (!regexIsValid) {
      setFormError('Enter a valid regular expression pattern (2–300 characters).');
      return;
    }
    const th = Number(threshold);
    const win = Number(windowSeconds);
    if (!Number.isFinite(th) || th < 1 || th > 10000) {
      setFormError('Threshold must be between 1 and 10,000.');
      return;
    }
    if (!Number.isFinite(win) || win < 1 || win > 86400) {
      setFormError('Window must be between 1 and 86,400 seconds.');
      return;
    }

    setIsSaving(true);
    try {
      await onSaveRule(
        {
          name: name.trim(),
          description: description.trim(),
          category,
          severity,
          pattern: pattern.trim(),
          threshold: th,
          windowSeconds: win,
          autoAction,
          mitreId: mitreId.trim() || 'T1000',
          enabled,
        },
        editingRule?.id
      );
      onSetModalOpen(false);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to save rule.');
    } finally {
      setIsSaving(false);
    }
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return rules.filter((r) => {
      if (categoryFilter !== 'all' && r.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        r.name.toLowerCase().includes(q) ||
        r.pattern.toLowerCase().includes(q) ||
        r.mitreId.toLowerCase().includes(q)
      );
    });
  }, [rules, search, categoryFilter]);

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-sm">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search rule name, regex, MITRE..."
            className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
          />
        </div>

        <select
          aria-label="Filter by rule category"
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value as 'all' | ThreatCategory)}
          className="px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] text-slate-700 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-blue-500"
        >
          <option value="all">All categories</option>
          {(Object.keys(CATEGORY_LABELS) as ThreatCategory[]).map((cat) => (
            <option key={cat} value={cat}>
              {CATEGORY_LABELS[cat]}
            </option>
          ))}
        </select>
      </div>

      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827] rounded-xl overflow-hidden">
        {filtered.length === 0 ? (
          <div className="py-16 px-6 text-center">
            <SlidersHorizontal className="w-7 h-7 text-slate-400 mx-auto mb-3" />
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
              {rules.length === 0 ? 'No detection rules configured' : 'No matching rules'}
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 mb-5">
              Create a signature rule to automatically evaluate server logs and trigger containment.
            </p>
            {rules.length === 0 && (
              <button
                type="button"
                onClick={openCreate}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
              >
                <Plus className="w-4 h-4" />
                Create Rule
              </button>
            )}
          </div>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {filtered.map((rule) => (
              <div
                key={rule.id}
                className="px-6 py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4 hover:bg-slate-50/70 dark:hover:bg-slate-800/30 transition-colors"
              >
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                    <span className="font-medium text-sm text-slate-900 dark:text-slate-100">
                      {rule.name}
                    </span>
                    <SeverityText severity={rule.severity} />
                    <span className="text-xs text-slate-500 dark:text-slate-400">
                      {CATEGORY_LABELS[rule.category]} · {rule.mitreId}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed max-w-3xl">
                    {rule.description}
                  </p>
                  <p className="text-xs font-mono text-slate-500 dark:text-slate-400 truncate max-w-2xl">
                    Pattern: {rule.pattern}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-4 lg:gap-6 shrink-0">
                  <div className="text-left lg:text-right text-xs">
                    <p className="font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {rule.threshold} / {rule.windowSeconds}s
                    </p>
                    <p className="text-slate-500 dark:text-slate-400">
                      {AUTO_ACTION_LABELS[rule.autoAction]}
                    </p>
                  </div>

                  <div className="text-left lg:text-right text-xs min-w-[52px]">
                    <p className="font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                      {rule.matchCount}
                    </p>
                    <p className="text-slate-500 dark:text-slate-400">hits</p>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      role="switch"
                      aria-checked={rule.enabled}
                      aria-label={`${rule.enabled ? 'Disable' : 'Enable'} ${rule.name}`}
                      onClick={() => onToggleRule(rule, !rule.enabled)}
                      className={`relative inline-flex h-6 w-11 items-center rounded-full transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 ${
                        rule.enabled ? 'bg-blue-600' : 'bg-slate-300 dark:bg-slate-700'
                      }`}
                    >
                      <span
                        className={`inline-block h-4 w-4 rounded-full bg-white transition-transform ${
                          rule.enabled ? 'translate-x-6' : 'translate-x-1'
                        }`}
                      />
                    </button>

                    <button
                      type="button"
                      onClick={() => openEdit(rule)}
                      aria-label={`Edit ${rule.name}`}
                      className="p-2 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                    >
                      <Pencil className="w-3.5 h-3.5" />
                    </button>

                    {confirmDeleteId === rule.id ? (
                      <button
                        type="button"
                        onClick={async () => {
                          await onDeleteRule(rule.id);
                          setConfirmDeleteId(null);
                        }}
                        className="px-2.5 py-1 text-xs font-medium text-white bg-red-600 hover:bg-red-700 rounded-md whitespace-nowrap"
                      >
                        Delete
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteId(rule.id)}
                        aria-label={`Delete ${rule.name}`}
                        className="p-2 rounded-lg text-slate-500 hover:text-red-600 dark:hover:text-red-400 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Create / Edit Rule Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div
            className="fixed inset-0 bg-slate-950/60"
            onClick={() => onSetModalOpen(false)}
            aria-hidden="true"
          />
          <form
            onSubmit={handleSubmit}
            className="relative z-10 w-full max-w-xl max-h-[90vh] overflow-y-auto bg-white dark:bg-[#111827] border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4"
          >
            <div className="flex items-center justify-between pb-3 border-b border-slate-200 dark:border-slate-800">
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-50">
                {editingRule ? 'Edit Detection Rule' : 'Create Detection Rule'}
              </h2>
              <button
                type="button"
                aria-label="Close modal"
                onClick={() => onSetModalOpen(false)}
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <label className="block sm:col-span-2">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Rule Name
                </span>
                <input
                  type="text"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="SSH Brute Force Burst"
                  className="mt-1 w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </label>

              <label className="block sm:col-span-2">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Description
                </span>
                <input
                  type="text"
                  required
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Flags repeated authentication failures targeting sshd."
                  className="mt-1 w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Category
                </span>
                <select
                  value={category}
                  onChange={(e) => setCategory(e.target.value as ThreatCategory)}
                  className="mt-1 w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                >
                  {(Object.keys(CATEGORY_LABELS) as ThreatCategory[]).map((cat) => (
                    <option key={cat} value={cat}>
                      {CATEGORY_LABELS[cat]}
                    </option>
                  ))}
                </select>
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Severity
                </span>
                <select
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value as ThreatSeverity)}
                  className="mt-1 w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </label>

              <label className="block sm:col-span-2">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Regex Pattern (case-insensitive)
                </span>
                <input
                  type="text"
                  required
                  value={pattern}
                  onChange={(e) => setPattern(e.target.value)}
                  placeholder="Failed password for|Invalid user"
                  className={`mt-1 w-full px-3 py-2 text-xs font-mono rounded-lg border bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 ${
                    pattern.length > 0 && !regexIsValid
                      ? 'border-red-500 focus:ring-red-500'
                      : 'border-slate-200 dark:border-slate-700 focus:ring-blue-500'
                  }`}
                />
              </label>

              <label className="block sm:col-span-2">
                <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  Quick Regex Test Line (optional)
                </span>
                <input
                  type="text"
                  value={sampleTestLine}
                  onChange={(e) => setSampleTestLine(e.target.value)}
                  placeholder="Paste a sample log line to test pattern matching live"
                  className="mt-1 w-full px-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
                {testMatches !== null && (
                  <p
                    className={`mt-1 text-xs font-medium ${
                      testMatches
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : 'text-slate-500 dark:text-slate-400'
                    }`}
                  >
                    {testMatches ? 'Pattern matched test line.' : 'No match on test line.'}
                  </p>
                )}
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Threshold (matches)
                </span>
                <input
                  type="number"
                  min={1}
                  max={10000}
                  required
                  value={threshold}
                  onChange={(e) => setThreshold(e.target.value)}
                  className="mt-1 w-full px-3 py-2 text-sm font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Window (seconds)
                </span>
                <input
                  type="number"
                  min={1}
                  max={86400}
                  required
                  value={windowSeconds}
                  onChange={(e) => setWindowSeconds(e.target.value)}
                  className="mt-1 w-full px-3 py-2 text-sm font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  Automated Response
                </span>
                <select
                  value={autoAction}
                  onChange={(e) => setAutoAction(e.target.value as RuleAutoAction)}
                  className="mt-1 w-full px-3 py-2 text-sm rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                >
                  <option value="alert_only">Alert only</option>
                  <option value="block_ip">Auto-block IP</option>
                  <option value="quarantine_host">Quarantine host</option>
                </select>
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  MITRE Technique ID
                </span>
                <input
                  type="text"
                  required
                  value={mitreId}
                  onChange={(e) => setMitreId(e.target.value)}
                  placeholder="T1110.001"
                  className="mt-1 w-full px-3 py-2 text-sm font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </label>
            </div>

            {formError && (
              <p className="text-xs text-red-600 dark:text-red-400" role="alert">
                {formError}
              </p>
            )}

            <div className="pt-3 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => onSetModalOpen(false)}
                className="px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg transition-colors"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={isSaving}
                className="px-4 py-2 text-sm font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-60 rounded-lg transition-colors"
              >
                {isSaving ? 'Saving...' : editingRule ? 'Save Rule' : 'Create Rule'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
