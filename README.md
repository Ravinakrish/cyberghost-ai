# CyberGhost AI — Frontend

A modern, dark-themed cybersecurity dashboard built with **React**, **TypeScript**, **Vite**, and **custom CSS**. All modules use local sample data and client-side simulated analyzers—no backend or external API connections are included yet.

## Pages

1. **Dashboard** (`/`) — KPI cards, threat activity chart (`7D`/`30D`/`90D`), category distribution donut chart, high-risk alerts table, and quick launch cards.
2. **Phishing URL Detection** (`/phishing`) — Interactive URL scanner with simulated heuristic checks, SVG risk score gauge, mock domain metadata, and filterable scan history.
3. **Spam SMS Detection** (`/spam-sms`) — Message analyzer with inline highlighted trigger keywords, scam confidence meter, category bar chart, and classification history.
4. **Fake Profile Similarity** (`/fake-profile`) — Side-by-side comparison form using live Levenshtein handle similarity, bio overlap, simulated avatar match, and flagged accounts table.
5. **Digital Threat Network Map** (`/threat-map`) — Interactive SVG node-link graph with node-type filters, minimum risk slider, zoom controls, edge highlighting, and node inspector sidebar.
6. **Reports** (`/reports`) — Searchable report archive, preview modal with chart breakdown, client-side **JSON/CSV export**, and sample report generator.

## Getting Started

```bash
npm install
npm run dev
```

To create a production build:

```bash
npm run build
npm run preview
```

## Project Structure

- `src/types/` — Shared TypeScript interfaces
- `src/data/` — Modular mock datasets (swap with API calls later)
- `src/utils/` — Formatters, simulated analyzers, and JSON/CSV export helpers
- `src/components/` — Layout shell (`Sidebar`, `Topbar`, `AppShell`), reusable UI components, and `ThreatGraph`
- `src/pages/` — One focused component per page
- `src/styles/` — Custom CSS design tokens, reset, layout, component, and page styles
