import DOMPurify from "dompurify";
import { marked } from "marked";
import { useEffect, useMemo, useState } from "react";
import { Download } from "lucide-react";
import { buttonClass } from "./ui/Button";
import { Card, Section } from "./ui/Card";

marked.use({
  renderer: {
    html() {
      return "";
    },
    // Reports quote hostile URLs, so links stay as text that cannot be clicked.
    link({ tokens }) {
      return this.parser.parseInline(tokens);
    },
    image() {
      return "";
    },
  },
});

export function ReportView({ markdown, runId }: { markdown: string; runId: string }) {
  const html = useMemo(() => {
    const raw = marked.parse(markdown, { async: false }) as string;
    return DOMPurify.sanitize(raw, { USE_PROFILES: { html: true } });
  }, [markdown]);

  const [href, setHref] = useState<string>();
  useEffect(() => {
    const url = URL.createObjectURL(new Blob([markdown], { type: "text/markdown" }));
    setHref(url);
    return () => URL.revokeObjectURL(url);
  }, [markdown]);

  return (
    <Section
      title="Report"
      actions={
        <a href={href} download={`${runId}.md`} className={buttonClass()}>
          <Download className="size-4" aria-hidden />
          Download
        </a>
      }
    >
      <Card className="p-5 sm:p-6">
        <article className="report-md" dangerouslySetInnerHTML={{ __html: html }} />
      </Card>
    </Section>
  );
}
