/*
 * Admin › Settings › Defaults & limits (/admin/limits redirects here).
 * Grounded/ResourcePage pill tabs use `?tab=personal|team|project` for the live type
 * defaults. There are no installation-wide limits (removed in migration 0026;
 * an old `?tab=installation` link opens the first tab). Each tab shows that scope's limits
 * table (components/scope-limits.tsx): three rate rows and stacked budgets
 * (one per period: daily, weekly, monthly, lifetime; each enforced over its
 * own window, with its reset rule in plain words). Each tab saves or discards
 * on its own (PUT replaces that scope's rates and full budget set); switching
 * tabs with unsaved edits asks first, and leaving the page is guarded too.
 * Blank means no limit at that scope. Money is exact integer micro-USD via
 * BigInt.
 *
 * Provenance: layout adapted from Grounded web/src/pages/admin/limits/
 * {platform,fields}.tsx (read-only reference).
 */
import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api, platformPath, type Session } from "../../lib/api";
import { invalidateApiPaths, invalidationForWritePath } from "../../lib/query-invalidation";
import { formatMicroUsd, type Policy } from "../../lib/governance";
import { budgetFor, draftErrors, draftLimits, draftOf, hasErrors, issuanceRows, limitsBody, limitsOf, limitsSaveError, MAX_KEY_ISSUANCES, periodName, rateRows, rateText, sameDraft, stackPeriods, storageText, type Limits, type LimitsDraft } from "../../lib/limits";
import { Button, ErrorNotice, Inline, Stack, useApi } from "../../components/ui";
import { DiscardChangesDialog, NavigationGuard } from "../../components/navigation-guard";
import { ResourcePage } from "../../components/resource-page";
import { LimitsTable } from "../../components/scope-limits";
import { Card } from "../../components/ui/card/card";
import { StickySaveBar } from "../../components/templates/sticky-save-bar";
import { Table, Td, Th, Tr } from "../../components/ui/table/table";
import { toast } from "../../components/ui/toast/toast";
import st from "./settings.module.css";
import s from "../shared.module.css";

export const limitScopes = [
  { id: "personal", label: "Personal default", description: "Each personal workspace, unless overridden.", path: `${platformPath}/workspace-types/personal/policy` },
  { id: "team", label: "Team default", description: "Each team, unless overridden.", path: `${platformPath}/workspace-types/team/policy` },
  { id: "project", label: "Project default", description: "Each project, unless overridden.", path: `${platformPath}/workspace-types/project/policy` },
] as const;
export type LimitScopeId = typeof limitScopes[number]["id"] | "compare";
/** The tab in the URL, or the first (personal) for anything else. */
export const limitScopeOf = (tab: string | undefined): LimitScopeId => tab === "compare" ? "compare" : limitScopes.find(scope => scope.id === tab)?.id ?? "personal";

export function PlatformLimits({ session, tab, onTabChange }: { session: Session; /** `?tab=` (routed); local state otherwise. */ tab?: string; onTabChange?: (tab: string) => void }) {
  const [localTab, setLocalTab] = useState<string>();
  const current = limitScopeOf(onTabChange ? tab : localTab);
  const go = (next: string) => onTabChange ? onTabChange(next) : setLocalTab(next);
  // Dirty guard on tab switch: a tab with unsaved edits asks before switching (the edits are discarded on confirm).
  const [dirty, setDirty] = useState(false), [pending, setPending] = useState<string>();
  const switching = useRef(false);
  useEffect(() => { switching.current = false; }, [current]);
  const changeTab = (next: string) => { if (next === current) return; if (dirty) { setPending(next); return; } go(next); };
  const confirmSwitch = () => { if (!pending) return; switching.current = true; setDirty(false); setPending(undefined); go(pending); };
  const currentLabel = limitScopes.find(scope => scope.id === current)?.label ?? "Defaults";
  return <>
    <ResourcePage title="Defaults & limits" description="Limits per workspace. Every limit that applies is enforced; the lowest wins."
      tab={current} onTabChange={changeTab}
      tabs={[
        ...limitScopes.map(scope => ({ value: scope.id, label: scope.label, content: <ScopeTab key={scope.id} scope={scope} writable={session.capabilities.platform_write} onDirtyChange={setDirty} /> })),
        { value: "compare", label: "Compare all", content: <CompareAllTab writable={session.capabilities.platform_write} onEdit={changeTab} /> },
      ]} />
    <DiscardChangesDialog open={pending !== undefined} onOpenChange={open => { if (!open) setPending(undefined); }}
      description={`Your changes to ${currentLabel} haven't been saved.`} onDiscard={confirmSwitch} />
    {/* Leaving the page (not a confirmed tab switch) is guarded by the router. */}
    {session.capabilities.platform_write && <NavigationGuard dirty={dirty} allow={() => switching.current} />}
  </>;
}

/** Side-by-side read-only matrix comparing Personal, Team, and Project defaults at a glance. */
function CompareAllTab({ writable, onEdit }: { writable: boolean; onEdit: (scope: string) => void }) {
  const personal = useApi<{ policy: Policy }>(limitScopes[0].path);
  const team = useApi<{ policy: Policy }>(limitScopes[1].path);
  const project = useApi<{ policy: Policy }>(limitScopes[2].path);
  const queries = [personal, team, project];
  const failed = queries.find(q => q.isError);
  if (failed) return <ErrorNotice error={failed.error} retry={() => queries.forEach(q => void q.refetch())} />;
  if (queries.some(q => q.isPending || !q.data)) return <p role="status">Loading defaults comparison…</p>;
  const values: Limits[] = queries.map(q => limitsOf(q.data!.policy));
  const issuanceShown = issuanceRows.some(r => values.some(v => v[r.key] !== undefined));
  const cell = (text: string) => text === "No limit" || text === "No budget" ? <span className={s.muted}>{text}</span> : text;
  const issuanceCell = (value: number | null | undefined) => value == null ? <span className={s.muted}>{MAX_KEY_ISSUANCES.toLocaleString("en-US")} (max)</span> : value.toLocaleString("en-US");
  const budgetCell = (limits: Limits, period: (typeof stackPeriods)[number]) => {
    const amount = budgetFor(limits, period);
    return amount === null ? <span className={s.muted}>No budget</span> : formatMicroUsd(amount);
  };
  const activePeriods = stackPeriods.filter(p => values.some(v => budgetFor(v, p) !== null));
  return <Stack gap={4}>
    <Card title="All workspace defaults" description="Side-by-side comparison of live defaults across workspace types." flush>
      <Table caption="Default limits comparison across workspace types" stack columns={["Limit", "Personal", "Team", "Project"]}>
        {rateRows.map(r => <Tr key={r.key}><Th scope="row">{r.label}</Th>{values.map((v, i) => <Td key={i}>{cell(rateText(v[r.key]))}</Td>)}</Tr>)}
        <Tr><Th scope="row">Storage</Th>{values.map((v, i) => <Td key={i}>{cell(storageText(v.storage_bytes))}</Td>)}</Tr>
        {issuanceShown && issuanceRows.map(r => <Tr key={r.key}><Th scope="row">{r.label}</Th>{values.map((v, i) => <Td key={i}>{issuanceCell(v[r.key])}</Td>)}</Tr>)}
        {(activePeriods.length ? activePeriods : (["month"] as const)).map(p => <Tr key={p}><Th scope="row">{periodName[p]} budget</Th>{values.map((v, i) => <Td key={i}>{budgetCell(v, p)}</Td>)}</Tr>)}
      </Table>
    </Card>
    <Inline gap={2} wrap>
      {limitScopes.map(scope => <Button key={scope.id} size="sm" variant="secondary" onClick={() => onEdit(scope.id)}>{writable ? `Edit ${scope.label.toLowerCase()}` : `View ${scope.label.toLowerCase()}`}</Button>)}
    </Inline>
  </Stack>;
}

/** One scope: its limits table (rates + stacked budgets) with its own save bar. */
function ScopeTab({ scope, writable, onDirtyChange }: { scope: typeof limitScopes[number]; writable: boolean; onDirtyChange: (dirty: boolean) => void }) {
  const client = useQueryClient(), q = useApi<{ policy: Policy }>(scope.path);
  const saved = q.isSuccess ? draftOf(limitsOf(q.data.policy)) : undefined;
  // Edits overlay the saved values; none means the table shows what the server has.
  const [edits, setEdits] = useState<LimitsDraft>(), form = edits ?? saved;
  const [busy, setBusy] = useState(false), [error, setError] = useState<unknown>();
  const changed = !!form && !!saved && !sameDraft(form, saved);
  const errors = form ? draftErrors(form, "free") : undefined, invalid = !!errors && hasErrors(errors);
  useEffect(() => { onDirtyChange(changed && !busy); }, [changed, busy]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => () => onDirtyChange(false), []); // eslint-disable-line react-hooks/exhaustive-deps
  async function save() {
    if (!form || invalid || busy) return;
    setBusy(true); setError(undefined);
    try {
      await api(scope.path, { method: "PUT", body: limitsBody(draftLimits(form), true) });
      await invalidateApiPaths(client, invalidationForWritePath(scope.path).paths);
      setEdits(undefined);
      toast.success("Limits saved", scope.label);
    } catch (caught) { setError(limitsSaveError(caught)); void invalidateApiPaths(client, invalidationForWritePath(scope.path).paths); }
    finally { setBusy(false); }
  }
  if (q.isError) return <ErrorNotice error={q.error} retry={() => void q.refetch()} />;
  if (!form || !errors) return <p role="status">Loading limits…</p>;
  return <Stack gap={6} className={st.form}>
    {error !== undefined && <ErrorNotice error={error} />}
    <Card title={scope.label} description={scope.description} flush>
      <LimitsTable caption={`${scope.label} limits`} scopeLabel={scope.label} draft={form} onChange={setEdits} editing={writable} busy={busy} errors={errors} emptyText="No limit" placeholder={() => "No limit"} storage />
    </Card>
    <p className={s.note}>Workspace overrides and workspace caps are on each team's and project's page. Raising a limit or changing a budget never resets spending.</p>
    {writable && <StickySaveBar open={changed} message={invalid ? "Not saved: fix the highlighted limits" : `Unsaved changes: ${scope.label}`}><Button variant="secondary" disabled={busy} onClick={() => { setEdits(undefined); setError(undefined); }}>Discard</Button><Button loading={busy} disabled={invalid} onClick={() => void save()}>Save limits</Button></StickySaveBar>}
  </Stack>;
}
