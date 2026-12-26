import { ThreatReport } from '../types/threat';

export function exportReportsAsJson(reports: ThreatReport[]): void {
  const blob = new Blob([JSON.stringify(reports, null, 2)], {
    type: 'application/json',
  });
  triggerDownload(blob, 'cyberghost-ai-reports.json');
}

export function exportReportsAsCsv(reports: ThreatReport[]): void {
  const headers = [
    'ID',
    'Title',
    'Module',
    'Severity',
    'Status',
    'Created At',
    'Findings Count',
    'Blocked Count',
    'Summary',
  ];

  const escapeCsv = (val: string | number) =>
    `"${String(val).replace(/"/g, '""')}"`;

  const rows = reports.map((r) =>
    [
      r.id,
      r.title,
      r.module,
      r.severity,
      r.status,
      r.createdAt,
      r.findingsCount,
      r.blockedCount,
      r.summary,
    ]
      .map(escapeCsv)
      .join(',')
  );

  const csvContent = [headers.join(','), ...rows].join('\n');
  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  triggerDownload(blob, 'cyberghost-ai-reports.csv');
}

function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
