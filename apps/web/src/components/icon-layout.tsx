import type { ReactNode } from "react";
import st from "./provider-icon.module.css";

/** An icon beside text that stays on one line (labels, links). */
export function WithIcon({ icon, children }: { icon: ReactNode; children: ReactNode }) {
  return <span className={st.inline}>{icon}<span className={st.text}>{children}</span></span>;
}

/** A table cell: the icon beside a primary line and its secondary lines. */
export function IconCell({ icon, children }: { icon: ReactNode; children: ReactNode }) {
  return <span className={st.cell}>{icon}<span className={st.cellText}>{children}</span></span>;
}

/**
 * A record page's title with its logo on the left, like the list rows (ui-principles 11). The logo is decorative;
 * the heading's accessible name stays the title text.
 */
export function TitleWithIcon({ icon, children }: { icon: ReactNode; children: ReactNode }) {
  return <span className={st.title} data-title-icon="">{icon}<span className={st.text}>{children}</span></span>;
}
