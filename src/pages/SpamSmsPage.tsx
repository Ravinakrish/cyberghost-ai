import React, { useMemo, useState } from 'react';
import { AlertCircle, Info, MessageSquareWarning, Sparkles } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Card, CardHeader } from '../components/common/Card';
import { ProgressBar } from '../components/common/ProgressBar';
import { RiskBadge } from '../components/common/RiskBadge';
import {
  INITIAL_SMS_HISTORY,
  SMS_CATEGORY_STATS,
  SMS_PRESETS,
} from '../data/smsData';
import { analyzeSmsMessage } from '../services/api';
import { SmsScanResult } from '../types/threat';
import { getRiskColor } from '../utils/formatters';

/** Highlight matched trigger keywords cleanly inside the SMS preview box */
function renderHighlightedText(text: string, triggers: string[]): React.ReactNode {
  const keywords = triggers.filter((t) => t !== 'embedded link');
  if (keywords.length === 0) return text;

  const escaped = keywords.map((k) => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const regex = new RegExp(`(${escaped.join('|')})`, 'gi');
  const parts = text.split(regex);

  return parts.map((part, idx) => {
    const isMatch = keywords.some((k) => k.toLowerCase() === part.toLowerCase());
    return isMatch ? (
      <mark className="trigger-mark" key={`${part}-${idx}`}>
        {part}
      </mark>
    ) : (
      <span key={`${part}-${idx}`}>{part}</span>
    );
  });
}

export function SpamSmsPage() {
  const [sender, setSender] = useState(SMS_PRESETS[0].sender);
  const [message, setMessage] = useState(SMS_PRESETS[0].message);
  const [history, setHistory] = useState<SmsScanResult[]>(INITIAL_SMS_HISTORY);
  const [activeResult, setActiveResult] = useState<SmsScanResult>(
    INITIAL_SMS_HISTORY[0]
  );
  const [filter, setFilter] = useState<'All' | SmsScanResult['verdict']>('All');
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);

  const runAnalysis = async (targetSender: string, targetMessage: string) => {
    const trimmedMessage = targetMessage.trim();
    if (!trimmedMessage || isAnalyzing) return;

    setIsAnalyzing(true);
    setScanError(null);

    try {
      const result = await analyzeSmsMessage(targetSender.trim(), trimmedMessage);
      setActiveResult(result);
      setHistory((prev) => [result, ...prev]);
    } catch (err) {
      setScanError(
        err instanceof Error
          ? err.message
          : 'Unable to analyze SMS message right now. Please check backend connection.'
      );
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleAnalyze = (event: React.FormEvent) => {
    event.preventDefault();
    void runAnalysis(sender, message);
  };

  const filteredHistory = useMemo(() => {
    if (filter === 'All') return history;
    return history.filter((item) => item.verdict === filter);
  }, [history, filter]);

  return (
    <div className="page-stack">
      {/* Input Analyzer */}
      <Card>
        <CardHeader
          title="SMS Message Analyzer"
          subtitle="Test suspicious text messages for urgency, OTP theft, and delivery scam lures"
        />
        <form onSubmit={handleAnalyze} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="field" style={{ maxWidth: 320 }}>
            <label htmlFor="sms-sender">Sender ID / Phone Number</label>
            <input
              id="sms-sender"
              type="text"
              className="input mono"
              value={sender}
              onChange={(e) => setSender(e.target.value)}
              placeholder="+1-844-555-0192"
              disabled={isAnalyzing}
            />
          </div>
          <div className="field">
            <label htmlFor="sms-message">Message Content</label>
            <textarea
              id="sms-message"
              className="textarea"
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              placeholder="Paste the SMS text you want to evaluate..."
              disabled={isAnalyzing}
            />
          </div>
          {scanError && (
            <div
              className="advice-callout"
              role="alert"
              style={{
                borderColor: 'rgba(239, 68, 68, 0.35)',
                background: 'rgba(239, 68, 68, 0.1)',
              }}
            >
              <AlertCircle size={18} style={{ color: '#ef4444', flexShrink: 0 }} />
              <div>
                <strong>Scan Failed:</strong> {scanError}
              </div>
            </div>
          )}
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, justifyContent: 'space-between', alignItems: 'center' }}>
            <div className="chip-group">
              <span className="text-subtle" style={{ fontSize: '0.78rem' }}>
                Load sample:
              </span>
              {SMS_PRESETS.map((preset) => (
                <button
                  key={preset.label}
                  type="button"
                  className="chip"
                  disabled={isAnalyzing}
                  onClick={() => {
                    setSender(preset.sender);
                    setMessage(preset.message);
                    void runAnalysis(preset.sender, preset.message);
                  }}
                >
                  {preset.label}
                </button>
              ))}
            </div>
            <button type="submit" className="btn btn-primary" disabled={isAnalyzing}>
              <Sparkles size={16} />
              {isAnalyzing ? 'Analyzing...' : 'Classify Message'}
            </button>
          </div>
        </form>
      </Card>

      {/* Classification Result + Chart */}
      <div className="result-grid">
        <Card>
          <CardHeader
            title="Detection Result"
            subtitle={`From: ${activeResult.sender} · Category: ${activeResult.category}`}
            action={<RiskBadge risk={activeResult.risk} label={activeResult.verdict} />}
          />

          <div style={{ marginBottom: 16 }}>
            <ProgressBar
              label="Scam Confidence"
              value={activeResult.confidence}
              color={getRiskColor(activeResult.risk)}
            />
          </div>

          <div className="text-subtle" style={{ fontSize: '0.75rem', marginBottom: 6 }}>
            HIGHLIGHTED TRIGGER ANALYSIS
          </div>
          <div className="sms-preview-box" style={{ marginBottom: 16 }}>
            {renderHighlightedText(activeResult.message, activeResult.triggers)}
          </div>

          <div className="chip-group" style={{ marginBottom: 16 }}>
            <span className="text-subtle" style={{ fontSize: '0.78rem' }}>
              Detected triggers:
            </span>
            {activeResult.triggers.length > 0 ? (
              activeResult.triggers.map((t) => (
                <span key={t} className="badge badge-high">
                  {t}
                </span>
              ))
            ) : (
              <span className="badge badge-safe">None found</span>
            )}
          </div>

          <div className="advice-callout">
            <Info size={18} style={{ color: '#60a5fa', flexShrink: 0 }} />
            <div>
              <strong>Recommended Action:</strong> {activeResult.advice}
            </div>
          </div>
        </Card>

        <Card>
          <CardHeader
            title="Spam SMS by Category"
            subtitle="Monthly sample volume across fraud types"
          />
          <div className="chart-container">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={SMS_CATEGORY_STATS}
                layout="vertical"
                margin={{ top: 8, right: 20, left: 20, bottom: 0 }}
              >
                <CartesianGrid
                  strokeDasharray="3 3"
                  horizontal={false}
                  stroke="rgba(148,163,184,0.12)"
                />
                <XAxis type="number" stroke="#64748b" fontSize={12} />
                <YAxis
                  type="category"
                  dataKey="category"
                  stroke="#94a3b8"
                  fontSize={12}
                  width={108}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    border: '1px solid rgba(148,163,184,0.25)',
                    borderRadius: 10,
                    fontSize: 12,
                  }}
                />
                <Bar dataKey="count" name="Messages" radius={[0, 8, 8, 0]}>
                  {SMS_CATEGORY_STATS.map((entry) => (
                    <Cell key={entry.category} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>

      {/* History Table */}
      <Card>
        <CardHeader
          title="Recent SMS Classifications"
          subtitle="Select a row to view highlighted trigger phrases"
          action={
            <div className="chip-group">
              {(['All', 'Phishing', 'Spam', 'Safe'] as const).map((status) => (
                <button
                  key={status}
                  type="button"
                  className={`chip ${filter === status ? 'active' : ''}`}
                  onClick={() => setFilter(status)}
                >
                  {status}
                </button>
              ))}
            </div>
          }
        />
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Sender</th>
                <th>Message Preview</th>
                <th>Category</th>
                <th>Verdict</th>
                <th>Confidence</th>
                <th>Time</th>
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
                  <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                    <MessageSquareWarning
                      size={14}
                      style={{ marginRight: 6, verticalAlign: 'middle', color: '#8b5cf6' }}
                    />
                    {item.sender}
                  </td>
                  <td style={{ maxWidth: 320 }}>
                    <div className="truncate text-muted">{item.message}</div>
                  </td>
                  <td>{item.category}</td>
                  <td>
                    <RiskBadge risk={item.risk} label={item.verdict} />
                  </td>
                  <td className="mono">{item.confidence}%</td>
                  <td className="text-muted">{item.scannedAt}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
