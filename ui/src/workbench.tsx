import { createRoot, type Root } from "react-dom/client";
import { Badge } from "./components/badge";
import { Button } from "./components/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "./components/table";

type CoverageRow = {
  key: string;
  category: string;
  resource?: string;
  title: string;
  source: string;
  verdict: string;
  onOpen: () => void;
};

const statusClasses: Record<string, string> = {
  "Passed": "pass",
  "Failed": "fail",
  "Not assessed": "insufficient_evidence",
};

function CoverageTable({ rows }: { rows: CoverageRow[] }) {
  if (!rows.length) return <p className="muted">No assessment coverage is available.</p>;

  return (
    <Table aria-label="Control coverage">
      <TableHeader>
        <TableRow>
          <TableHead scope="col">OWASP category</TableHead>
          <TableHead scope="col">Check</TableHead>
          <TableHead scope="col">Source</TableHead>
          <TableHead scope="col">Verdict</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((row) => (
          <TableRow key={row.key}>
            <TableCell>{row.category}</TableCell>
            <TableCell>
              <Button variant="link" size="sm" type="button" className="text-action" onClick={row.onOpen}>
                <span>{row.title}{row.resource && <small>{row.resource}</small>}</span>
              </Button>
            </TableCell>
            <TableCell>{row.source}</TableCell>
            <TableCell>
              <Badge variant="ghost" className={`chip ${statusClasses[row.verdict] ?? ""}`}>
                {row.verdict}
              </Badge>
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

declare global {
  interface Window {
    renderCoverageTable: (container: HTMLElement, rows: CoverageRow[]) => void;
  }
}

const coverageRoots = new WeakMap<HTMLElement, Root>();

window.renderCoverageTable = (container, rows) => {
  let root = coverageRoots.get(container);
  if (!root) {
    root = createRoot(container);
    coverageRoots.set(container, root);
  }
  root.render(<CoverageTable rows={rows} />);
};

type ChangeRow = {
  title: string;
  subtitle: string;
  state: string;
  label: string;
  note: string;
  before?: string;
  after?: string;
  onOpen: () => void;
};

function ChangeRows({ rows }: { rows: ChangeRow[] }) {
  return <>{rows.map((row, index) => (
    <Button key={index} variant="ghost" size="lg" type="button" className="highlight" onClick={row.onOpen}>
      <Badge variant="ghost" className={'chip '+row.state}>{row.label}</Badge>
      <span><strong>{row.title}</strong><small>{row.subtitle}</small></span>
      {row.before !== undefined && row.after !== undefined
        ? <span className="note difference">
            <span>{row.before}</span>
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 12h17m-7-7 7 7-7 7" /></svg>
            <b>{row.after}</b>
          </span>
        : <span className="note">{row.note}</span>}
      <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 6l6 6-6 6" /></svg>
    </Button>
  ))}</>;
}

declare global {
  interface Window {
    renderChanges: (container: HTMLElement, rows: ChangeRow[]) => void;
  }
}

const changeRoots = new WeakMap<HTMLElement, Root>();
window.renderChanges = (container, rows) => {
  let root = changeRoots.get(container);
  if (!root) {
    root = createRoot(container);
    changeRoots.set(container, root);
  }
  root.render(<ChangeRows rows={rows} />);
};
