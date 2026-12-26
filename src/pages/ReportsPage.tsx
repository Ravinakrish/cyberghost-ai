import React, { useMemo, useState } from 'react';
import {
  Download,
  Eye,
  FileBarChart2,
  FileJson,
  Plus,
  ShieldCheck,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Card } from '../components/common/Card';
import { Modal } from '../components/common/Modal';
import { RiskBadge } from '../components/common/RiskBadge';
import { INITIAL_REPORTS } from '../data/reportsData';
import { RiskLevel, ThreatModule, ThreatReport } from '../types/threat';
import { exportReportsAsCsv, exportReportsAsJson } from '../utils/exportUtils';

export function ReportsPage() {
  const [reports, setReports] = useState<ThreatReport[]>(INITIAL_REPORTS);
  const [search, setSearch] = useState('');
  const [moduleFilter, setModuleFilter] = useState<'All' | ThreatModule | 'All Modules'>('All');
  const [previewReport, setPreviewReport] = useState<ThreatReport | null>(null);
  const [createOpen, setCreateOpen] = useState(false);

  // New sample report form state
  const [newTitle, setNewTitle] = useState('');
  const [newModule, setNewModule] = useState<ThreatModule | 'All Modules'>('Phishing URL');
  const [newSeverity, setNewSeverity] = useState<RiskLevel>('medium');

  const filteredReports = useMemo(() => {
    return reports.filter((r) => {
      const matchesModule = moduleFilter === 'All' || r.module === moduleFilter;
      const matchesSearch =
        r.title.toLowerCase().includes(search.toLowerCase()) ||
        r.id.toLowerCase().includes(search.toLowerCase());
      return matchesModule && matchesSearch;
    });
  }, [reports, moduleFilter, search]);

  const handleCreateReport = (event: React.FormEvent) => {
    event.preventDefault();
    if (!newTitle.trim()) return;

    const findingsCount = 40 + Math.floor(Math.random() * 120);
    const blockedCount = Math.floor(findingsCount * 0.94);

    const created: ThreatReport = {
      id: `RPT-2026-0${42 + reports.length}`,
      title: newTitle.trim(),
      module: newModule,
      severity: newSeverity,
      status: newSeverity === 'critical' || newSeverity === 'high' ? 'Critical' : 'Generated',
      createdAt: '2026-12-24',
      findingsCount,
      blockedCount,
      summary: `Simulated intelligence snapshot generated locally for ${newModule}. All metrics represent placeholder demo data ready for future API integration.`,
      findings: [
        `Identified ${findingsCount} candidate events across the sample dataset.`,
        `Blocked or mitigated ${blockedCount} items under simulated scoring rules.`,
        'Recommended review: correlate findings inside the Digital Threat Network Map.',
      ],
      breakdown: [
        { label: 'Flagged High', count: Math.round(findingsCount * 0.35) },
        { label: 'Medium Risk', count: Math.round(findingsCount * 0.4) },
        { label: 'Low / Info', count: Math.round(findingsCount * 0.25) },
      ],
    };

    setReports((prev) => [created, ...prev]);
    setNewTitle('');
    setCreateOpen(false);
    setPreviewReport(created);
  };

  return (
    <div className="page-stack">
      {/* Actions & Filters */}
      <Card>
        <div className="toolbar-row" style={{ marginBottom: 14 }}>
          <div>
            <h3 className="card-title">Intelligence Reports Archive</h3>
            <p className="card-subtitle">
              {filteredReports.length} report(s) available · Pure client-side sample data & exports
            </p>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => exportReportsAsCsv(filteredReports)}
            >
              <Download size={15} />
              Export CSV
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => exportReportsAsJson(filteredReports)}
            >
              <FileJson size={15} />
              Export JSON
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => setCreateOpen(true)}
            >
              <Plus size={15} />
              Generate Sample Report
            </button>
          </div>
        </div>

        <div className="toolbar-row" style={{ marginBottom: 0 }}>
          <input
            type="search"
            className="input toolbar-search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search report ID or title..."
          />
          <div className="chip-group">
            {(
              ['All', 'Phishing URL', 'Spam SMS', 'Fake Profile', 'All Modules'] as const
            ).map((mod) => (
              <button
                key={mod}
                type="button"
                className={`chip ${moduleFilter === mod ? 'active' : ''}`}
                onClick={() => setModuleFilter(mod)}
              >
                {mod}
              </button>
            ))}
          </div>
        </div>
      </Card>

      {/* Report Cards Grid */}
      <div className="reports-grid">
        {filteredReports.map((report) => (
          <Card key={report.id} className="report-card" interactive>
            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, alignItems: 'flex-start' }}>
              <div>
                <div className="mono text-purple" style={{ fontSize: '0.75rem', marginBottom: 4 }}>
                  {report.id} · {report.module}
                </div>
                <h4 style={{ fontSize: '1.03rem', fontWeight: 600 }}>{report.title}</h4>
              </div>
              <RiskBadge risk={report.severity} />
            </div>

            <p className="text-muted" style={{ fontSize: '0.86rem' }}>
              {report.summary}
            </p>

            <div className="report-card-meta">
              <span>
                <FileBarChart2 size={13} style={{ verticalAlign: 'middle', marginRight: 4 }} />
                {report.findingsCount} findings
              </span>
              <span>
                <ShieldCheck size={13} style={{ verticalAlign: 'middle', marginRight: 4 }} />
                {report.blockedCount} blocked
              </span>
              <span>Date: {report.createdAt}</span>
            </div>

            <div className="report-card-footer">
              <span
                className={`badge ${
                  report.status === 'Critical'
                    ? 'badge-critical'
                    : report.status === 'Scheduled'
                      ? 'badge-low'
                      : 'badge-info'
                }`}
              >
                {report.status}
              </span>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setPreviewReport(report)}
              >
                <Eye size={14} />
                Preview Report
              </button>
            </div>
          </Card>
        ))}
      </div>

      {/* Preview Modal */}
      <Modal
        isOpen={Boolean(previewReport)}
        onClose={() => setPreviewReport(null)}
        title={previewReport?.title ?? ''}
        subtitle={
          previewReport
            ? `${previewReport.id} · ${previewReport.module} · Generated ${previewReport.createdAt}`
            : undefined
        }
      >
        {previewReport && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
              <RiskBadge risk={previewReport.severity} />
              <span className="badge badge-info">{previewReport.status}</span>
              <span className="text-muted" style={{ fontSize: '0.82rem' }}>
                {previewReport.findingsCount} findings · {previewReport.blockedCount} blocked
              </span>
            </div>

            <p className="text-muted" style={{ fontSize: '0.9rem' }}>
              {previewReport.summary}
            </p>

            <div>
              <h4 style={{ fontSize: '0.9rem', fontWeight: 600, marginBottom: 10 }}>
                Findings Breakdown
              </h4>
              <div style={{ width: '100%', height: 210 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={previewReport.breakdown}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" />
                    <XAxis dataKey="label" stroke="#94a3b8" fontSize={12} />
                    <YAxis stroke="#64748b" fontSize={12} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        border: '1px solid rgba(148,163,184,0.25)',
                        borderRadius: 10,
                        fontSize: 12,
                      }}
                    />
                    <Bar dataKey="count" name="Events" fill="#8b5cf6" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div>
              <h4 style={{ fontSize: '0.9rem', fontWeight: 600, marginBottom: 10 }}>
                Key Findings
              </h4>
              <div className="report-findings-list">
                {previewReport.findings.map((finding, idx) => (
                  <div className="report-finding-item" key={idx}>
                    {finding}
                  </div>
                ))}
              </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10 }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => exportReportsAsJson([previewReport])}
              >
                <FileJson size={14} /> Download JSON
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => setPreviewReport(null)}
              >
                Close
              </button>
            </div>
          </div>
        )}
      </Modal>

      {/* Generate New Report Modal */}
      <Modal
        isOpen={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Generate Sample Report"
        subtitle="Creates a local mock snapshot in your current session"
      >
        <form onSubmit={handleCreateReport} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="field">
            <label htmlFor="report-title">Report Title</label>
            <input
              id="report-title"
              className="input"
              required
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="e.g., Holiday Smishing Threat Brief"
            />
          </div>
          <div className="profile-form-grid">
            <div className="field">
              <label htmlFor="report-module">Module Scope</label>
              <select
                id="report-module"
                className="select"
                value={newModule}
                onChange={(e) =>
                  setNewModule(e.target.value as ThreatModule | 'All Modules')
                }
              >
                <option value="Phishing URL">Phishing URL</option>
                <option value="Spam SMS">Spam SMS</option>
                <option value="Fake Profile">Fake Profile</option>
                <option value="Threat Network">Threat Network</option>
                <option value="All Modules">All Modules</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="report-severity">Severity Level</label>
              <select
                id="report-severity"
                className="select"
                value={newSeverity}
                onChange={(e) => setNewSeverity(e.target.value as RiskLevel)}
              >
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
          </div>
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 6 }}>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setCreateOpen(false)}
            >
              Cancel
            </button>
            <button type="submit" className="btn btn-primary">
              Create Snapshot
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
