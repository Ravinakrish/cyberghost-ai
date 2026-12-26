import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Link2,
  Search,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { Card, CardHeader } from '../components/common/Card';
import { RiskBadge } from '../components/common/RiskBadge';
import { ScoreGauge } from '../components/common/ScoreGauge';
import { INITIAL_PHISHING_HISTORY, PHISHING_PRESETS } from '../data/phishingData';
import { PhishingScanResult } from '../types/threat';
import { analyzeUrlMock } from '../utils/mockAnalyzers';

export function PhishingPage() {
  const [urlInput, setUrlInput] = useState(PHISHING_PRESETS[0].url);
  const [history, setHistory] = useState<PhishingScanResult[]>(
    INITIAL_PHISHING_HISTORY
  );
  const [activeResult, setActiveResult] = useState<PhishingScanResult>(
    INITIAL_PHISHING_HISTORY[0]
  );
  const [searchQuery, setSearchQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<'All' | PhishingScanResult['verdict']>('All');

  const handleAnalyze = (event: React.FormEvent) => {
    event.preventDefault();
    if (!urlInput.trim()) return;
    const result = analyzeUrlMock(urlInput);
    setActiveResult(result);
    setHistory((prev) => [result, ...prev]);
  };

  const filteredHistory = useMemo(() => {
    return history.filter((item) => {
      const matchesFilter = verdictFilter === 'All' || item.verdict === verdictFilter;
      const matchesSearch = item.url.toLowerCase().includes(searchQuery.toLowerCase());
      return matchesFilter && matchesSearch;
    });
  }, [history, searchQuery, verdictFilter]);

  return (
    <div className="page-stack">
      {/* Scanner Card */}
      <Card>
        <CardHeader
          title="Interactive URL Scanner"
          subtitle="Paste any link to run client-side simulated phishing heuristics (no network requests)"
        />
        <form onSubmit={handleAnalyze} className="scanner-form-row">
          <div className="scanner-input-wrap">
            <Link2 size={17} className="scanner-input-icon" />
            <input
              type="text"
              className="input"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://example-login-verify.xyz/account"
              aria-label="URL to analyze"
            />
          </div>
          <button type="submit" className="btn btn-primary">
            <Search size={16} />
            Analyze URL
          </button>
        </form>

        <div className="chip-group" style={{ marginTop: 14 }}>
          <span className="text-subtle" style={{ fontSize: '0.78rem' }}>
            Try sample:
          </span>
          {PHISHING_PRESETS.map((preset) => (
            <button
              key={preset.label}
              type="button"
              className="chip"
              onClick={() => {
                setUrlInput(preset.url);
                const result = analyzeUrlMock(preset.url);
                setActiveResult(result);
              }}
            >
              {preset.label}
            </button>
          ))}
        </div>
      </Card>

      {/* Active Result & Signals */}
      <div className="result-grid">
        <Card>
          <CardHeader
            title="Scan Verdict & Heuristic Signals"
            subtitle="Simulated scoring breakdown for the selected URL"
            action={<RiskBadge risk={activeResult.risk} label={activeResult.verdict} />}
          />

          <div className="result-summary-row" style={{ marginBottom: 20 }}>
            <ScoreGauge score={activeResult.score} label="Threat Score" />
            <div className="result-details">
              <div className="text-subtle" style={{ fontSize: '0.76rem' }}>
                ANALYZED TARGET
              </div>
              <div
                className="mono"
                style={{
                  wordBreak: 'break-all',
                  fontSize: '0.92rem',
                  color: '#e2e8f0',
                }}
              >
                {activeResult.url}
              </div>
              <div className="text-muted" style={{ fontSize: '0.84rem' }}>
                Verdict:{' '}
                <strong style={{ color: '#f1f5f9' }}>{activeResult.verdict}</strong> ·
                Scanned {activeResult.scannedAt}
              </div>
            </div>
          </div>

          <div className="signal-list">
            {activeResult.signals.map((signal) => {
              const Icon =
                signal.status === 'pass'
                  ? CheckCircle2
                  : signal.status === 'warn'
                    ? AlertTriangle
                    : XCircle;
              const color =
                signal.status === 'pass'
                  ? '#10b981'
                  : signal.status === 'warn'
                    ? '#f59e0b'
                    : '#ef4444';

              return (
                <div className="signal-item" key={signal.label}>
                  <Icon size={18} style={{ color, flexShrink: 0, marginTop: 2 }} />
                  <div>
                    <strong>{signal.label}</strong>
                    <span>{signal.detail}</span>
                  </div>
                </div>
              );
            })}
          </div>
        </Card>

        <Card>
          <CardHeader
            title="Simulated Domain Metadata"
            subtitle="Mock WHOIS & routing attributes for demo preview"
          />
          <div className="meta-grid" style={{ marginBottom: 18 }}>
            <div className="meta-tile">
              <span>Domain Age</span>
              <strong>{activeResult.domainAgeDays} days</strong>
            </div>
            <div className="meta-tile">
              <span>Transport Security</span>
              <strong>{activeResult.hasSsl ? 'HTTPS Enabled' : 'Plain HTTP'}</strong>
            </div>
            <div className="meta-tile">
              <span>Redirect Hops</span>
              <strong>{activeResult.redirects}</strong>
            </div>
            <div className="meta-tile">
              <span>Risk Tier</span>
              <strong style={{ textTransform: 'capitalize' }}>
                {activeResult.risk}
              </strong>
            </div>
            <div className="meta-tile" style={{ gridColumn: '1 / -1' }}>
              <span>Registrar (Sample)</span>
              <strong>{activeResult.registrar}</strong>
            </div>
          </div>

          <div className="advice-callout">
            <ShieldAlert size={20} style={{ color: '#60a5fa', flexShrink: 0 }} />
            <div>
              <strong>Analyst Note:</strong>{' '}
              {activeResult.score >= 65
                ? 'Avoid visiting this link or entering credentials. Report the domain to your security team.'
                : activeResult.score >= 35
                  ? 'Multiple caution signals detected. Confirm the URL directly from a trusted bookmark.'
                  : 'This link looks clean under basic heuristic checks. Always stay vigilant for unexpected redirects.'}
            </div>
          </div>
        </Card>
      </div>

      {/* Scan History Table */}
      <Card>
        <CardHeader
          title="Recent URL Scans"
          subtitle="Click any row to reload its detailed breakdown above"
        />
        <div className="toolbar-row">
          <input
            type="search"
            className="input toolbar-search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter scanned URLs..."
          />
          <div className="chip-group">
            {(['All', 'High Risk', 'Suspicious', 'Safe'] as const).map((status) => (
              <button
                key={status}
                type="button"
                className={`chip ${verdictFilter === status ? 'active' : ''}`}
                onClick={() => setVerdictFilter(status)}
              >
                {status}
              </button>
            ))}
          </div>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>URL</th>
                <th>Verdict</th>
                <th>Score</th>
                <th>SSL</th>
                <th>Domain Age</th>
                <th>Scanned</th>
              </tr>
            </thead>
            <tbody>
              {filteredHistory.map((item) => (
                <tr
                  key={item.id}
                  className={`row-clickable ${
                    activeResult.id === item.id ? 'row-selected' : ''
                  }`}
                  onClick={() => setActiveResult(item)}
                >
                  <td className="mono" style={{ maxWidth: 340 }}>
                    <div className="truncate">{item.url}</div>
                  </td>
                  <td>
                    <RiskBadge risk={item.risk} label={item.verdict} />
                  </td>
                  <td className="mono">{item.score}/100</td>
                  <td className="text-muted">{item.hasSsl ? 'HTTPS' : 'HTTP'}</td>
                  <td className="text-muted">{item.domainAgeDays}d</td>
                  <td className="text-muted">{item.scannedAt}</td>
                </tr>
              ))}
              {filteredHistory.length === 0 && (
                <tr>
                  <td colSpan={6} className="text-muted" style={{ textAlign: 'center', padding: 24 }}>
                    No scanned URLs match your current filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
