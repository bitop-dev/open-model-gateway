import { Suspense, lazy, useEffect, useLayoutEffect, useRef, useState, type ComponentType, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useLocation, useNavigate } from "@tanstack/react-router";
import { abortRequests, api, ApiError, API, type AuthConfig, type Session, type Workspace } from "../lib/api";
import { canView, inWorkspacePortal, type DashboardSearch, type Page } from "../lib/permissions";
import { dashboardHref, parseDashboardLocation } from "../lib/locations";
import { clearRememberedPortals, landingSearch, resolveDashboardSearch, isAdminPage } from "../lib/navigation";
import { parseCompareIds } from "../lib/model-compare";
import { ActionProvider, ApiScopeProvider, Button, ErrorNotice, Heading, Alert, Stack } from "../components/ui";
import { DashboardNavigationProvider } from "../components/navigation-link";
import { ErrorBoundary } from "../components/error-boundary";
import { DashboardShell } from "../components/layout/shell";
import { InstallationLogo } from "../components/layout/installation-logo";
import { AlertDialog } from "../components/ui/dialog/dialog";
import { CrumbProvider } from "../components/layout/breadcrumbs";
import s from "./shared.module.css";
import signIn from "./sign-in.module.css";
import { Card, CardBody } from "../components/ui/card/card";
import { LogIn } from "lucide-react";
import { toast } from "../components/ui/toast/toast";

// React.lazy requires a ComponentType<any> constraint on its type parameter.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function lazyComponent<M extends { [P in K]: ComponentType<any> }, K extends keyof M>(load: () => Promise<M>, name: K) {
  return lazy(() => load().then(module => ({ default: module[name] })));
}

// Shared dynamic import loaders so React.lazy and route preloading reuse the same split chunks.
const loadHomePortal = () => import("./home-portal");
const loadOverview = () => import("./overview");
const loadOrganization = () => import("./organization");
const loadAlerts = () => import("./alerts");
const loadAccessRequests = () => import("./access-requests");
const loadAccessReviews = () => import("./access-reviews");
const loadWorkspace = () => import("./workspace");
const loadKeyDetail = () => import("./key-detail");
const loadRequests = () => import("./requests");
const loadRequestDetail = () => import("./request-detail");
const loadFiles = () => import("./files");
const loadBatches = () => import("./batches");
const loadLogsSession = () => import("./logs-session");
const loadWorkspaceModel = () => import("./workspace-model");
const loadModelCompare = () => import("./model-compare");
const loadResourceDetails = () => import("./resource-details");
const loadGovernance = () => import("./governance");
const loadScheduledReports = () => import("./scheduled-reports");
const loadStart = () => import("./start");
const loadHierarchy = () => import("./hierarchy");
const loadModelAccess = () => import("./model-access");
const loadCatalog = () => import("./catalog");
const loadModelSetup = () => import("./model-setup");
const loadCatalogDetails = () => import("./catalog-details");
const loadGeneralSettings = () => import("./settings/general");
const loadPrivacySettings = () => import("./settings/privacy");
const loadEmailSettings = () => import("./settings/email");
const loadAuditExportSettings = () => import("./settings/audit-export");
const loadSignInSettings = () => import("./settings/sign-in");
const loadWorkspaceTemplates = () => import("./workspace-templates");
const loadLogs = () => import("./logs");
const loadLegalHolds = () => import("./legal-holds");
const loadGuardrails = () => import("./guardrails");
const loadKeySafety = () => import("./key-safety");
const loadAdminTokens = () => import("./admin-tokens");

const pageLoaders: Partial<Record<Page, () => Promise<unknown>>> = {
  home: loadHomePortal,
  overview: loadOverview,
  profile: loadOverview,
  "accept-invitation": loadOrganization,
  invitations: loadOrganization,
  "platform-audit": loadOrganization,
  notifications: loadAlerts,
  "settings-alerts": loadAlerts,
  "alert-rule-detail": loadAlerts,
  "workspace-alert-detail": loadAlerts,
  "access-requests": loadAccessRequests,
  "platform-access-requests": loadAccessRequests,
  "access-reviews": loadAccessReviews,
  "platform-access-reviews": loadAccessReviews,
  "access-review-detail": loadAccessReviews,
  keys: loadWorkspace,
  grants: loadWorkspace,
  "key-detail": loadKeyDetail,
  requests: loadRequests,
  "request-detail": loadRequestDetail,
  "platform-log-detail": loadRequestDetail,
  files: loadFiles,
  "batch-detail": loadBatches,
  "session-detail": loadLogsSession,
  "platform-log-session": loadLogsSession,
  "workspace-model": loadWorkspaceModel,
  "model-compare": loadModelCompare,
  "platform-model-compare": loadModelCompare,
  "workspace-settings": loadResourceDetails,
  "workspace-detail": loadResourceDetails,
  governance: loadGovernance,
  costs: loadGovernance,
  "platform-costs": loadGovernance,
  policies: loadGovernance,
  routing: loadGovernance,
  pricing: loadGovernance,
  "platform-report-run": loadScheduledReports,
  "workspace-report-run": loadScheduledReports,
  "platform-overview": loadStart,
  users: loadHierarchy,
  "user-detail": loadHierarchy,
  "platform-teams": loadHierarchy,
  "platform-projects": loadHierarchy,
  "cost-centers": loadHierarchy,
  oidc: loadHierarchy,
  catalogs: loadModelAccess,
  "catalog-detail": loadModelAccess,
  models: loadCatalog,
  providers: loadCatalog,
  deployments: loadCatalog,
  "model-new": loadModelSetup,
  "model-detail": loadCatalogDetails,
  "provider-detail": loadCatalogDetails,
  "deployment-detail": loadCatalogDetails,
  "settings-general": loadGeneralSettings,
  "settings-privacy": loadPrivacySettings,
  "settings-email": loadEmailSettings,
  "settings-audit-export": loadAuditExportSettings,
  "settings-sign-in": loadSignInSettings,
  "workspace-templates": loadWorkspaceTemplates,
  "workspace-template-detail": loadWorkspaceTemplates,
  "platform-logs": loadLogs,
  "legal-holds": loadLegalHolds,
  guardrails: loadGuardrails,
  "key-safety": loadKeySafety,
  "admin-tokens": loadAdminTokens,
};

/** Preloads only the single lazy route chunk for `pathname` (no-op for bare `/` sign-in). */
export async function preloadDashboardRoute(pathname: string): Promise<void> {
  if (!pathname || pathname === "/") return;
  const page = parseDashboardLocation(pathname)?.page;
  const load = page ? pageLoaders[page] : undefined;
  if (load) await load();
}

// Home and user-scoped pages.
const HomePortal = lazyComponent(loadHomePortal, "HomePortal");
const Profile = lazyComponent(loadOverview, "Profile");
const AcceptInvitation = lazyComponent(loadOrganization, "AcceptInvitation");
const NotificationsPage = lazyComponent(loadAlerts, "NotificationsPage");
const AccessRequestsPage = lazyComponent(loadAccessRequests, "AccessRequestsPage");
const AccessReviewInbox = lazyComponent(loadAccessReviews, "AccessReviewInbox");
const AccessReviewDetail = lazyComponent(loadAccessReviews, "AccessReviewDetail");

// Workspace portal pages.
const Overview = lazyComponent(loadOverview, "Overview");
const Keys = lazyComponent(loadWorkspace, "Keys");
const Grants = lazyComponent(loadWorkspace, "Grants");
const KeyDetail = lazyComponent(loadKeyDetail, "KeyDetail");
const Requests = lazyComponent(loadRequests, "Requests");
const RequestDetailPage = lazyComponent(loadRequestDetail, "RequestDetailPage");
const FilesPage = lazyComponent(loadFiles, "FilesPage");
const BatchDetailPage = lazyComponent(loadBatches, "BatchDetailPage");
const SessionDetailPage = lazyComponent(loadLogsSession, "SessionDetailPage");
const WorkspaceModelPage = lazyComponent(loadWorkspaceModel, "WorkspaceModelPage");
const ModelComparePage = lazyComponent(loadModelCompare, "ModelComparePage");
const WorkspaceSettings = lazyComponent(loadResourceDetails, "WorkspaceSettings");
const Governance = lazyComponent(loadGovernance, "Governance");
const Costs = lazyComponent(loadGovernance, "Costs");
const AlertRulePage = lazyComponent(loadAlerts, "AlertRulePage");
const ReportRunPage = lazyComponent(loadScheduledReports, "ReportRunPage");

// Admin portal pages.
const PlatformOverview = lazyComponent(loadStart, "PlatformOverview");
const PlatformTeams = lazyComponent(loadHierarchy, "PlatformTeams");
const PlatformUsers = lazyComponent(loadHierarchy, "PlatformUsers");
const UserDetail = lazyComponent(loadHierarchy, "UserDetail");
const OidcMappings = lazyComponent(loadHierarchy, "OidcMappings");
const CostCenters = lazyComponent(loadHierarchy, "CostCenters");
const WorkspaceDetail = lazyComponent(loadResourceDetails, "WorkspaceDetail");
const PlatformModelAccess = lazyComponent(loadModelAccess, "PlatformModelAccess");
const CatalogDetail = lazyComponent(loadModelAccess, "CatalogDetail");
const Models = lazyComponent(loadCatalog, "Models");
const Providers = lazyComponent(loadCatalog, "Providers");
const Deployments = lazyComponent(loadCatalog, "Deployments");
const AddModel = lazyComponent(loadModelSetup, "AddModel");
const ModelDetail = lazyComponent(loadCatalogDetails, "ModelDetail");
const ProviderDetail = lazyComponent(loadCatalogDetails, "ProviderDetail");
const DeploymentDetail = lazyComponent(loadCatalogDetails, "DeploymentDetail");
const PlatformPolicies = lazyComponent(loadGovernance, "PlatformPolicies");
const PlatformCosts = lazyComponent(loadGovernance, "PlatformCosts");
const Routing = lazyComponent(loadGovernance, "Routing");
const Pricing = lazyComponent(loadGovernance, "Pricing");
const GeneralSettingsPage = lazyComponent(loadGeneralSettings, "GeneralSettingsPage");
const PrivacySettingsPage = lazyComponent(loadPrivacySettings, "PrivacySettingsPage");
const EmailSettingsPage = lazyComponent(loadEmailSettings, "EmailSettingsPage");
const AuditExportSettingsPage = lazyComponent(loadAuditExportSettings, "AuditExportSettingsPage");
const SignInSettingsPage = lazyComponent(loadSignInSettings, "SignInSettingsPage");
const AdminAlertsPage = lazyComponent(loadAlerts, "AdminAlertsPage");
const PlatformAccessRequestsPage = lazyComponent(loadAccessRequests, "PlatformAccessRequestsPage");
const WorkspaceTemplatesPage = lazyComponent(loadWorkspaceTemplates, "WorkspaceTemplatesPage");
const WorkspaceTemplateDetail = lazyComponent(loadWorkspaceTemplates, "WorkspaceTemplateDetail");
const PlatformAccessReviewsPage = lazyComponent(loadAccessReviews, "PlatformAccessReviewsPage");
const LogsPage = lazyComponent(loadLogs, "LogsPage");
const PlatformRequestDetailPage = lazyComponent(loadRequestDetail, "PlatformRequestDetailPage");
const PlatformSessionDetailPage = lazyComponent(loadLogsSession, "PlatformSessionDetailPage");
const AuditHistory = lazyComponent(loadOrganization, "AuditHistory");
const LegalHolds = lazyComponent(loadLegalHolds, "LegalHolds");
const AdminGuardrails = lazyComponent(loadGuardrails, "AdminGuardrails");
const KeySafetyPage = lazyComponent(loadKeySafety, "KeySafetyPage");
const AdminTokensPage = lazyComponent(loadAdminTokens, "AdminTokensPage");
/** The sign-in URL: returns to the current dashboard page afterwards (the server validates the path and drops anything unsafe). */
export function loginHref(location: { pathname: string; search: string } | undefined = typeof window === "undefined" ? undefined : window.location): string {
  if (!location) return "/api/v1/auth/login";
  const params = new URLSearchParams(location.search); params.delete("auth_error");
  const here = `${location.pathname}${params.size ? `?${params}` : ""}`;
  return here === "/" || !here.startsWith("/") || here.startsWith("//") ? "/api/v1/auth/login" : `/api/v1/auth/login?return_to=${encodeURIComponent(here)}`;
}
/** Grounded-style centered sign-in (brand, card, one SSO action). Provenance: Grounded web/src/session.tsx SignInPage. */
const SIGNED_OUT = "omg.enterprise.signedOut";
/** Sign-out reloads the page, so the confirmation travels in sessionStorage and is shown once on the sign-in page. */
export function takeSignedOutNotice(storage: Pick<Storage, "getItem" | "removeItem"> = window.sessionStorage): boolean {
  try { const set = storage.getItem(SIGNED_OUT) === "1"; if (set) storage.removeItem(SIGNED_OUT); return set; } catch { return false; }
}
/** `branding`: the public sign-in configuration; its uploaded logo replaces the Portal mark (alt: the installation name). */
export function AuthRequired({ error, refresh, denied = false, branding }: { error?: unknown; refresh: () => void; denied?: boolean; branding?: AuthConfig }) {
  useEffect(() => { if (takeSignedOutNotice()) toast.success("You're signed out"); }, []);
  return <main className={signIn.page}><div className={signIn.column}>
    <div className={signIn.brand}><InstallationLogo logo={branding?.logo} alt={branding?.installation_name ?? ""} className={signIn.mark} /><h1 className={signIn.title}>Open Model Gateway</h1><p className={signIn.subtitle}>Models for your personal, team and project workspaces</p></div>
    <Card className={signIn.card}><CardBody className={signIn.body}><Stack gap={5}>
      <div><h2 className={signIn.heading}>Sign in</h2><p className={signIn.lead}>Use your organization account to continue.</p></div>
      {denied && <Alert tone="warning" title="No access yet">Ask a platform admin to add you.</Alert>}
      {error !== undefined && !(error instanceof ApiError && error.status === 401) && <ErrorNotice error={error} retry={refresh} />}
      <Button block render={<a href={loginHref()} />}><LogIn aria-hidden /> Sign in with single sign-on</Button>
    </Stack></CardBody></Card>
    {!denied && <p className={signIn.note}>Signing in alone doesn't give access; a platform admin gives you a role.</p>}
  </div></main>;
}
function PermissionNotice({ title = "Access not available", description = "You can't open this page here. Try another workspace or reload your access." }: { title?: string; description?: string }) { return <Stack gap={6} className={s.page}><Heading title={title} description={description} /></Stack>; }
function PageFallback() { return <div className={s.page}><p role="status">Loading page…</p></div>; }
function DashboardView({ session, search, workspace, navigate, workspaceUnavailable = false }: { session: Session; search: DashboardSearch; workspace?: Workspace; navigate: (next: DashboardSearch) => void; workspaceUnavailable?: boolean }): ReactNode {
  const changeTab = (tab: string) => navigate({ ...search, tab: tab === "overview" ? undefined : tab, q: undefined, offset: undefined }), props = { session, id: search.record ?? "", tab: search.tab, onTabChange: changeTab };
  if (!canView(search.page ?? "overview", session, workspace)) return <PermissionNotice />;
  switch (search.page) {
    case "platform-overview": return <PlatformOverview session={session} />;
    case "users": return <PlatformUsers session={session} />;
    case "user-detail": return search.record ? <UserDetail {...props} /> : <PermissionNotice title="Missing user identifier" />;
    case "platform-teams": return <PlatformTeams session={session} kind="team" />;
    case "platform-projects": return <PlatformTeams session={session} kind="project" />;
    case "workspace-detail": return search.record ? <WorkspaceDetail {...props} kind={search.kind} /> : <PermissionNotice title="Missing workspace identifier" />;
    case "catalogs": return <PlatformModelAccess session={session} />;
    case "catalog-detail": return search.record ? <CatalogDetail {...props} /> : <PermissionNotice title="Missing catalog identifier" />;
    case "models": return <Models session={session} />;
    case "model-new": return <AddModel session={session} connection={search.connection} />;
    case "providers": return <Providers session={session} />;
    case "deployments": return <Deployments session={session} />;
    case "model-detail": return search.record ? <ModelDetail {...props} /> : <PermissionNotice title="Missing model identifier" />;
    case "provider-detail": return search.record ? <ProviderDetail {...props} /> : <PermissionNotice title="Missing provider identifier" />;
    case "deployment-detail": return search.record ? <DeploymentDetail {...props} /> : <PermissionNotice title="Missing deployment identifier" />;
    case "policies": return <PlatformPolicies session={session} tab={search.tab} onTabChange={changeTab} />;
    case "settings-general": return <GeneralSettingsPage session={session} />;
    case "settings-privacy": return <PrivacySettingsPage session={session} />;
    case "settings-email": return <EmailSettingsPage session={session} />;
    case "settings-audit-export": return <AuditExportSettingsPage session={session} />;
    case "settings-sign-in": return <SignInSettingsPage session={session} />;
    case "settings-alerts": return <AdminAlertsPage session={session} tab={search.tab} onTabChange={changeTab} />;
    case "alert-rule-detail": return search.record ? <AlertRulePage key={search.record} session={session} scope={{ kind: "platform" }} id={search.record} /> : <PermissionNotice title="Missing alert rule identifier" />;
    case "notifications": return <NotificationsPage session={session} />;
    case "platform-report-run": return search.record && search.run ? <ReportRunPage session={session} schedule={search.record} run={search.run} /> : <PermissionNotice title="Missing report identifier" />;
    case "access-requests": return <AccessRequestsPage tab={search.tab} onTabChange={changeTab} />;
    case "platform-access-requests": return <PlatformAccessRequestsPage session={session} />;
    case "workspace-templates": return <WorkspaceTemplatesPage session={session} />;
    case "access-reviews": return <AccessReviewInbox session={session} />;
    case "platform-access-reviews": return <PlatformAccessReviewsPage session={session} />;
    case "access-review-detail": return search.record ? <AccessReviewDetail session={session} id={search.record} /> : <PermissionNotice title="Missing access review identifier" />;
    case "workspace-template-detail": return search.record ? <WorkspaceTemplateDetail session={session} id={search.record} /> : <PermissionNotice title="Missing template identifier" />;
    case "platform-costs": return <PlatformCosts session={session} />;
    case "platform-logs": return <LogsPage scope={{ kind: "platform" }} />;
    case "platform-log-detail": return search.record ? <PlatformRequestDetailPage session={session} id={search.record} /> : <PermissionNotice title="Missing request identifier" />;
    case "platform-log-session": return <PlatformSessionDetailPage session={session} />;
    case "cost-centers": return <CostCenters session={session} />;
    case "oidc": return <OidcMappings session={session} />;
    case "platform-audit": return <AuditHistory />;
    case "legal-holds": return <LegalHolds session={session} />;
    case "guardrails": return <AdminGuardrails session={session} tab={search.tab} onTabChange={changeTab} />;
    case "key-safety": return <KeySafetyPage session={session} />;
    case "admin-tokens": return <AdminTokensPage session={session} />;
    case "platform-model-compare": return <ModelComparePage scope={{ kind: "platform" }} ids={parseCompareIds(search.ids)} />;
    case "routing": return <Routing session={session} />;
    case "pricing": return <Pricing session={session} />;
    case "home": return <HomePortal session={session} notice={workspaceUnavailable && <Alert title="Workspace not found or not available">Choose another workspace from Home.</Alert>} />;
    case "profile": return <Profile session={session} />;
    case "accept-invitation": return <AcceptInvitation email={session.user.email} />;
    default: if (!workspace) return <PermissionNotice title="Select an accessible workspace" />;
  }
  switch (search.page) {
    case "overview": return <Overview session={session} workspace={workspace} />;
    case "keys": return <Keys session={session} workspace={workspace} />;
    case "requests": return <Requests session={session} workspace={workspace} />;
    case "files": return <FilesPage session={session} workspace={workspace} />;
    case "batch-detail": return search.record ? <BatchDetailPage session={session} workspace={workspace} id={search.record} /> : <PermissionNotice title="Missing batch identifier" />;
    case "session-detail": return <SessionDetailPage session={session} workspace={workspace} />;
    case "request-detail": return search.record ? <RequestDetailPage session={session} workspace={workspace} id={search.record} /> : <PermissionNotice title="Missing request identifier" />;
    case "key-detail": return search.record ? <KeyDetail session={session} workspace={workspace} id={search.record} /> : <PermissionNotice title="Missing key identifier" />;
    case "grants": return <Grants session={session} workspace={workspace} />;
    case "model-compare": return <ModelComparePage scope={{ kind: "workspace", workspace }} ids={parseCompareIds(search.ids)} />;
    case "workspace-model": return search.record ? <WorkspaceModelPage session={session} workspace={workspace} id={search.record} /> : <PermissionNotice title="Missing model identifier" />;
    case "workspace-alert-detail": return search.record ? <AlertRulePage key={search.record} session={session} scope={{ kind: "workspace", ws: workspace.id }} workspace={workspace} id={search.record} /> : <PermissionNotice title="Missing alert rule identifier" />;
    case "workspace-settings": return <WorkspaceSettings session={session} workspace={workspace} tab={search.tab} onTabChange={changeTab} />;
    case "governance": return <Governance session={session} workspace={workspace} />;
    case "workspace-report-run": return search.record && search.run ? <ReportRunPage session={session} workspace={workspace} schedule={search.record} run={search.run} /> : <PermissionNotice title="Missing report identifier" />;
    case "costs": return <Costs session={session} workspace={workspace} />;
    case "invitations": return <AcceptInvitation email={session.user.email} />;
    default: return <PermissionNotice title="Page not found" />;
  }
}
export function DashboardContent(props: { session: Session; search: DashboardSearch; workspace?: Workspace; navigate: (next: DashboardSearch) => void; workspaceUnavailable?: boolean }) {
  const boundaryKey = `${props.search.page}:${props.workspace?.id ?? ""}:${props.search.record ?? ""}:${props.search.tab ?? ""}:${props.search.run ?? ""}`;
  return <ErrorBoundary resetKey={boundaryKey}><Suspense fallback={<PageFallback />}><DashboardView {...props} /></Suspense></ErrorBoundary>;
}
declare module "@tanstack/history" {
  interface HistoryState { workspaceUnavailable?: boolean }
}
type AccessState = { navigation: string | undefined; phase: "ready" | "checking" | "denied" | "ended"; automaticUsed: boolean };
const nonSession = (query: { queryKey: readonly unknown[] }) => query.queryKey[0] !== "session";
/** Removes remembered portal/workspace pointers from both storages when a session ends. */
function clearPortalStorage() {
  try { clearRememberedPortals(window.localStorage); } catch { /* Storage is optional. */ }
  try { clearRememberedPortals(window.sessionStorage); } catch { /* Storage is optional. */ }
}
export function Home() {
  const location = useLocation(), routerNavigate = useNavigate(), client = useQueryClient(), [ended, setEnded] = useState(false), [logoutError, setLogoutError] = useState<unknown>(), [loggingOut, setLoggingOut] = useState(false), [confirmLogout, setConfirmLogout] = useState(false), mounted = useRef(true);
  const navigation = location.state.__TSR_key;
  const access = useRef<AccessState>({ navigation, phase: "ready", automaticUsed: false });
  const [accessView, setAccessView] = useState(access.current);
  const accessPhase = accessView.navigation === navigation ? accessView.phase : "ready";
  const session = useQuery({ queryKey: ["session"], queryFn: ({ signal }) => api<Session>(`${API}/me`, { signal }), retry: false, refetchOnWindowFocus: true, staleTime: 0, enabled: !ended });
  // Public sign-in configuration (the installation logo), only needed while signed out.
  const signedOut = ended || session.isError;
  const branding = useQuery({ queryKey: ["auth-config"], queryFn: ({ signal }) => api<AuthConfig>(`${API}/auth/config`, { signal }), retry: false, staleTime: 300_000, enabled: signedOut });
  const authorization = session.data ? JSON.stringify(session.data) : undefined, identity = useRef<string | undefined>(undefined);
  // A saved history entry alone cannot replay another document's transient notice.
  const [workspaceNotice, setWorkspaceNotice] = useState(false);
  // Redirect context contains no workspace identifier and never supplies authority.
  const navigate = (next: DashboardSearch, replace = false, workspaceUnavailable = false) => { setWorkspaceNotice(workspaceUnavailable); const target = new URL(dashboardHref(next), window.location.origin); void routerNavigate({ to: target.pathname as "/", search: Object.fromEntries(target.searchParams), replace, state: workspaceUnavailable ? { workspaceUnavailable: true } : {} }); };
  const query = new URLSearchParams(); for (const [key, value] of Object.entries(location.search)) if (value !== undefined) query.set(key, String(value));
  const parsed = parseDashboardLocation(`${location.pathname}${query.size ? `?${query}` : ""}`);
  const search: DashboardSearch = session.data ? resolveDashboardSearch(parsed ?? { page: "overview" }, session.data) : { page: "overview" };
  const workspace = session.data?.workspaces.find(w => w.id === search.ws);
  const unavailableWorkspace = !!session.data && !!search.ws && (!workspace || !inWorkspacePortal(session.data, workspace));
  useLayoutEffect(() => {
    if (access.current.navigation === navigation) return;
    const previous = access.current;
    const next: AccessState = { navigation, phase: previous.phase === "ended" ? "ended" : "ready", automaticUsed: false };
    access.current = next;
    // A new history entry (even at the same pathname) owns a fresh budget.
    // Cancel the old revalidation before its response can update this entry.
    if (previous.phase === "checking") void client.cancelQueries({ queryKey: ["session"], exact: true });
    setAccessView(next);
  }, [navigation, client]);
  useEffect(() => {
    mounted.current = true;
    const onUnauthorized = () => {
      if (access.current.phase === "ended") return;
      const next: AccessState = { ...access.current, phase: "ended" };
      access.current = next;
      abortRequests(); void client.cancelQueries(); client.clear(); clearPortalStorage();
      // Batch the render so every event listener can fence its live controls
      // before React unmounts them; the authority/cache fences above are immediate.
      setAccessView(next); setConfirmLogout(false); setEnded(true);
    };
    const refreshAccess = (event: Event) => {
      const current = access.current;
      if (current.phase === "ended") return;
      const detail: unknown = event instanceof CustomEvent ? event.detail : undefined;
      const automatic = !!detail && typeof detail === "object" && "cause" in detail && detail.cause === "forbidden";
      // Other listeners still receive every refusal and retire their credentials.
      // An already-hidden view shares the one pending probe, never cancels it.
      if (automatic && current.phase === "checking") return;
      const denied = automatic && current.automaticUsed;
      // Each immutable state is an async ticket: only its own /me completion
      // can reveal content. Fence it before abort/cancel completes older work.
      // Repeated refusals in a denied shell must not remount even the shell.
      const next: AccessState = denied && current.phase === "denied" ? current : { ...current, phase: denied ? "denied" : "checking", automaticUsed: current.automaticUsed || automatic };
      access.current = next;
      abortRequests();
      const cancelled = client.cancelQueries();
      client.removeQueries({ predicate: nonSession });
      client.getMutationCache().clear();
      if (next !== current) { setAccessView(next); setConfirmLogout(false); }
      if (denied) return;
      void (async () => {
        await cancelled;
        if (!mounted.current || access.current !== next) return;
        await session.refetch();
        if (!mounted.current || access.current !== next) return;
        const ready: AccessState = { ...next, phase: "ready" };
        access.current = ready; setAccessView(ready);
      })();
    };
    window.addEventListener("omg:unauthorized", onUnauthorized); window.addEventListener("omg:access-refresh", refreshAccess);
    return () => {
      mounted.current = false;
      access.current = { ...access.current }; // invalidate the captured async ticket
      if (access.current.phase === "checking") void client.cancelQueries({ queryKey: ["session"], exact: true });
      window.removeEventListener("omg:unauthorized", onUnauthorized); window.removeEventListener("omg:access-refresh", refreshAccess);
    };
  }, [client, session.refetch]);
  useEffect(() => { if (session.error instanceof ApiError && [401, 403].includes(session.error.status)) {
    access.current = { ...access.current, phase: "ended" };
    abortRequests(); void client.cancelQueries(); client.clear(); clearPortalStorage(); setEnded(true); if (session.error.status === 403) setLogoutError(session.error);
  } }, [session.error, client]);
  useEffect(() => { if (identity.current && authorization && identity.current !== authorization) {
    const staleScope = (q: { queryKey: readonly unknown[] }) => q.queryKey[0] === "api" && q.queryKey[1] !== authorization;
    void client.cancelQueries({ predicate: staleScope }); client.removeQueries({ predicate: staleScope });
  } identity.current = authorization; }, [authorization, client]);
  useEffect(() => { if (!session.data) return; const current = session.data;
    // Sign-in (and the bare root) lands on Home with Personal selected. Unavailable locations fall back to Home too.
    let selection: Storage | undefined; try { selection = window.sessionStorage; } catch { /* Storage is optional. */ }
    const restore: DashboardSearch = { page: "home" };
    if (!parsed || location.pathname === "/") { navigate(landingSearch(current, selection), true); return; }
    if (new URL(dashboardHref(search), window.location.origin).pathname !== location.pathname) { navigate(search, true); return; }
    // The Workspace portal follows membership: platform staff manage other teams and projects from Admin.
    if (unavailableWorkspace) { navigate(restore, true, true); return; }
    if (isAdminPage(search.page ?? "overview") && !current.capabilities.platform_read) { navigate(restore, true); return; }
  }, [session.data, location.pathname, location.search]);
  useEffect(() => { const heading = document.querySelector<HTMLElement>("#main h1"); if (heading) { heading.tabIndex = -1; heading.focus({ preventScroll: true }); } }, [location.pathname]);
  const logout = async (confirmed = false) => { if (loggingOut) return; if (!confirmed && document.querySelector('[data-dirty="true"]')) { setConfirmLogout(true); return; } setConfirmLogout(false); setLoggingOut(true); setLogoutError(undefined);
    access.current = { ...access.current, phase: "ended" };
    abortRequests(); await client.cancelQueries(); client.clear(); clearPortalStorage(); setEnded(true);
    try { await api(`${API}/auth/logout`, { method: "POST" }); try { window.sessionStorage.setItem(SIGNED_OUT, "1"); } catch { /* Storage is optional. */ } if (mounted.current) window.location.assign("/"); } catch (error) { if (mounted.current) { setLogoutError(error); setLoggingOut(false); } }
  };
  const callbackDenied = query.get("auth_error") === "access_denied" || new URLSearchParams(window.location.search).get("auth_error") === "access_denied";
  if (ended) return <AuthRequired branding={branding.data} denied={callbackDenied} error={logoutError} refresh={() => { const next: AccessState = { navigation, phase: "ready", automaticUsed: false }; access.current = next; setAccessView(next); setEnded(false); void session.refetch(); }} />;
  if (session.isPending || accessPhase === "checking") return <main className={s.page}><p role="status">Checking current access…</p></main>;
  if (session.isError || !session.data) return <AuthRequired branding={branding.data} denied={callbackDenied} error={session.error} refresh={() => void session.refetch()} />;
  const current = session.data;
  // The complete live authorization snapshot keys all content and dialogs. Revocation remounts the
  // scope, aborts transport, and drops query entries before another identity can inspect them.
  return <ApiScopeProvider session={current}><DashboardNavigationProvider search={search} navigate={navigate}><CrumbProvider><ActionProvider key={`${authorization}:${location.pathname}:${accessPhase === "denied" ? "denied" : "ready"}`}><DashboardShell session={current} search={search} workspace={unavailableWorkspace ? undefined : workspace} accessDenied={accessPhase === "denied"} navigate={navigate} logout={() => void logout()} refresh={() => window.dispatchEvent(new Event("omg:access-refresh"))}>{accessPhase === "denied" || unavailableWorkspace ? <PermissionNotice /> : <DashboardContent key={`${location.pathname}:${workspace?.id ?? "platform"}`} session={current} search={search} workspace={workspace} navigate={navigate} workspaceUnavailable={workspaceNotice && location.state.workspaceUnavailable === true} />}</DashboardShell><AlertDialog open={confirmLogout} onOpenChange={setConfirmLogout} title="Sign out without saving?" description="Unsaved changes and one-time credentials will be cleared. In-flight requests will be aborted." confirmLabel="Sign out" cancelLabel="Keep editing" onConfirm={() => void logout(true)} /></ActionProvider></CrumbProvider></DashboardNavigationProvider></ApiScopeProvider>;
}
