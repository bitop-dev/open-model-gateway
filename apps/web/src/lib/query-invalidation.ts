import type { QueryClient } from "@tanstack/react-query";
import { API, platformPath, platformWorkspacePath, wsPath } from "./api";

export type InvalidationTarget = { paths: string[]; session: boolean };

function matchesPrefix(path: string, prefix: string): boolean {
  return path === prefix || path.startsWith(`${prefix}/`) || path.startsWith(`${prefix}?`);
}

/**
 * Invalidates cached API queries whose URL path (`queryKey[2]`) matches any of
 * the given path prefixes (exact match, subpath, or query string).
 */
export function invalidateApiPaths(client: QueryClient, prefixes: readonly string[]): Promise<void> {
  if (!prefixes.length) return Promise.resolve();
  return client.invalidateQueries({
    predicate: query => {
      if (query.queryKey[0] !== "api") return false;
      const path = query.queryKey[2];
      return typeof path === "string" && prefixes.some(prefix => matchesPrefix(path, prefix));
    },
  });
}

function decodeSegment(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

/** Maps a mutated management API path to the affected query prefixes and whether `/me` (`["session"]`) can change. */
export function invalidationForWritePath(rawPath: string): InvalidationTarget {
  const path = rawPath.split("?")[0];
  if (!path.startsWith(`${API}/`)) return { paths: [], session: false };
  const segments = path.slice(`${API}/`.length).split("/").filter(Boolean);
  const [root, second, third, fourth] = segments;

  if (root === "workspaces" && second) {
    const wsId = decodeSegment(second);
    const ws = wsPath(wsId);
    const pws = platformWorkspacePath(wsId);
    switch (third) {
      case undefined:
        return { paths: [ws, `${platformPath}/workspaces`, `${platformPath}/overview`, `${platformPath}/key-safety`], session: true };
      case "keys":
        return { paths: [`${ws}/keys`, `${ws}/key-issuance`, `${ws}/key-safety`, `${ws}/access`, `${platformPath}/key-safety`, `${API}/me/keys`, `${API}/me/access-reviews`, `${platformPath}/access-reviews`], session: false };
      case "service-accounts":
        return { paths: [`${ws}/service-accounts`, `${ws}/keys`, `${ws}/key-issuance`, `${ws}/key-safety`, `${platformPath}/key-safety`, `${API}/me/keys`, `${API}/me/access-reviews`, `${platformPath}/access-reviews`], session: false };
      case "files":
        return { paths: [`${ws}/files`, `${ws}/policy`, `${pws}/policy`, `${ws}/usage`, `${platformPath}/usage`], session: false };
      case "batches":
        return { paths: [`${ws}/batches`, `${ws}/files`, `${platformPath}/batches`], session: false };
      case "models":
        return { paths: [`${ws}/models`, `${ws}/catalog`, `${ws}/available-models`, `${ws}/access`, `${API}/me/models`], session: false };
      case "policy":
        return { paths: [`${ws}/policy`, `${pws}/policy`, `${ws}/access`, `${ws}/usage`, `${ws}/costs`], session: false };
      case "alerts":
        return { paths: [`${ws}/alerts`, `${API}/me/notifications`], session: false };
      case "report-schedules":
        return { paths: [`${ws}/report-schedules`], session: false };
      case "guardrails":
        return { paths: [`${ws}/guardrails`], session: false };
      case "holds":
      case "costs":
        return { paths: [`${ws}/holds`, `${ws}/policy`, `${pws}/policy`, `${ws}/usage`, `${ws}/costs`, `${ws}/cost-report`, `${ws}/requests`, `${ws}/logs`, `${platformPath}/holds`, `${platformPath}/usage`, `${platformPath}/cost-report`, `${platformPath}/logs`, `${API}/me/summary`], session: false };
      case "requests":
      case "logs":
      case "generations":
      case "sessions":
        return { paths: [`${ws}/requests`, `${ws}/logs`, `${ws}/generations`, `${ws}/sessions`, `${ws}/holds`, `${ws}/usage`, `${ws}/costs`, `${platformPath}/holds`, `${platformPath}/usage`, `${platformPath}/cost-report`, `${platformPath}/logs`], session: false };
      case "members":
      case "invitations":
        return { paths: [`${ws}/members`, `${ws}/member-candidates`, `${ws}/invitations`, `${ws}/keys`, `${ws}/key-safety`, `${pws}/members`, `${pws}/member-candidates`, `${platformPath}/workspaces`, `${platformPath}/users`, `${platformPath}/key-safety`, `${API}/me/keys`], session: true };
      case "access-requests":
        return { paths: [`${ws}/access-requests`, `${ws}/members`, `${ws}/member-candidates`, `${pws}/members`, `${pws}/member-candidates`, `${platformPath}/workspaces`, `${platformPath}/users`, `${ws}/models`, `${ws}/catalog`, `${ws}/available-models`, `${ws}/access`, `${API}/me/models`, `${API}/me/access-requests`, `${API}/access-request-targets`, `${platformPath}/access-requests`, `${API}/me/notifications`], session: true };
      default:
        return { paths: [`${ws}/${third}`], session: false };
    }
  }

  if (root === "platform" && second) {
    switch (second) {
      case "providers":
        return { paths: [`${platformPath}/providers`, `${platformPath}/deployments`, `${platformPath}/models`, `${platformPath}/overview`, `${API}/workspaces`], session: false };
      case "models":
      case "deployments":
      case "deployment-bulk-operations":
      case "model-setup":
        return { paths: [`${platformPath}/models`, `${platformPath}/deployments`, `${platformPath}/providers`, `${platformPath}/catalogs`, `${platformPath}/overview`, `${API}/workspaces`, `${API}/me/models`], session: false };
      case "catalogs":
      case "catalog-defaults":
        return { paths: [`${platformPath}/catalogs`, `${platformPath}/catalog-defaults`, `${platformPath}/workspace-types`, `${platformPath}/models`, `${platformPath}/workspaces`, `${platformPath}/overview`, `${API}/workspaces`, `${API}/me/models`], session: false };
      case "workspace-types":
        return { paths: [`${platformPath}/workspace-types`, `${platformPath}/catalogs`, `${platformPath}/catalog-defaults`, `${platformPath}/workspaces`, `${platformPath}/models`, `${API}/workspaces`], session: false };
      case "workspaces": {
        if (third) {
          const wsId = decodeSegment(third);
          const ws = wsPath(wsId);
          const pws = platformWorkspacePath(wsId);
          if (fourth === "policy") return { paths: [`${pws}/policy`, `${ws}/policy`, `${ws}/access`, `${platformPath}/workspaces`], session: false };
          if (fourth === "catalogs" || fourth === "models") return { paths: [pws, `${ws}/models`, `${ws}/catalog`, `${ws}/available-models`, `${ws}/access`, `${platformPath}/catalogs`, `${platformPath}/models`, `${API}/me/models`], session: false };
          if (fourth === "members") return { paths: [`${pws}/members`, `${pws}/member-candidates`, `${ws}/members`, `${ws}/member-candidates`, `${ws}/keys`, `${ws}/key-safety`, `${platformPath}/workspaces`, `${platformPath}/users`, `${platformPath}/key-safety`, `${API}/me/keys`], session: true };
          return { paths: [`${platformPath}/workspaces`, ws, `${platformPath}/overview`, `${platformPath}/key-safety`, `${API}/access-request-targets`], session: true };
        }
        return { paths: [`${platformPath}/workspaces`, `${platformPath}/overview`, `${API}/access-request-targets`], session: true };
      }
      case "users":
        return { paths: [`${platformPath}/users`, `${platformPath}/workspaces`, `${platformPath}/overview`, `${platformPath}/key-safety`, `${API}/workspaces`], session: true };
      case "oidc":
        return { paths: [`${platformPath}/oidc`, `${platformPath}/settings/sign-in`, `${platformPath}/users`, `${platformPath}/workspaces`, `${platformPath}/overview`, `${platformPath}/key-safety`, `${API}/workspaces`], session: true };
      case "cost-centers":
        return { paths: [`${platformPath}/cost-centers`, `${platformPath}/workspaces`], session: false };
      case "settings": {
        if (third === "general") return { paths: [`${platformPath}/settings/general`], session: true };
        if (third === "privacy") return { paths: [`${platformPath}/settings/privacy`, `${platformPath}/server-policy`, `${platformPath}/models`, `${platformPath}/deployments`], session: false };
        if (third === "storage") return { paths: [`${platformPath}/settings/storage`, `${platformPath}/settings/general`], session: false };
        if (third) return { paths: [`${platformPath}/settings/${third}`], session: false };
        return { paths: [`${platformPath}/settings`], session: false };
      }
      case "admin-tokens":
        return { paths: [`${platformPath}/admin-tokens`], session: false };
      case "alerts":
        return { paths: [`${platformPath}/alerts`, `${API}/me/notifications`], session: false };
      case "report-schedules":
        return { paths: [`${platformPath}/report-schedules`], session: false };
      case "guardrails":
        return { paths: [`${platformPath}/guardrails`, `${API}/workspaces`], session: false };
      case "legal-holds":
        return { paths: [`${platformPath}/legal-holds`, `${platformPath}/users`, `${platformPath}/workspaces`], session: false };
      case "key-safety":
        return { paths: [`${platformPath}/key-safety`], session: false };
      case "workspace-templates":
        return { paths: [`${platformPath}/workspace-templates`, `${platformPath}/workspaces`, `${platformPath}/overview`], session: true };
      case "access-requests":
        return { paths: [`${platformPath}/access-requests`, `${API}/me/access-requests`, `${API}/access-request-targets`, `${platformPath}/workspaces`, `${API}/workspaces`, `${API}/me/models`, `${API}/me/notifications`], session: true };
      case "access-reviews":
      case "access-review-schedules":
        return { paths: [`${platformPath}/access-reviews`, `${platformPath}/access-review-schedules`, `${API}/me/access-reviews`, `${platformPath}/workspaces`, `${platformPath}/users`, `${API}/me/notifications`], session: true };
      case "holds":
      case "reservations":
      case "logs":
      case "batches":
        return { paths: [`${platformPath}/holds`, `${platformPath}/reservations`, `${platformPath}/logs`, `${platformPath}/batches`, `${platformPath}/usage`, `${platformPath}/cost-report`, `${platformPath}/overview`], session: false };
      case "provider-cost-imports":
      case "provider-cost-mappings":
      case "provider-reconciliations":
        return { paths: [`${platformPath}/provider-cost-imports`, `${platformPath}/provider-cost-mappings`, `${platformPath}/provider-reconciliations`], session: false };
      default:
        return { paths: [`${platformPath}/${second}`], session: false };
    }
  }

  if (root === "invitations") {
    return { paths: [`${API}/invitations`, `${platformPath}/workspaces`], session: true };
  }
  if (root === "me" && second === "notifications") {
    return { paths: [`${API}/me/notifications`], session: false };
  }
  if (root === "me" && second === "access-requests") {
    return { paths: [`${API}/me/access-requests`, `${API}/access-request-targets`, `${platformPath}/access-requests`, `${API}/workspaces`, `${API}/me/notifications`], session: false };
  }
  if (root === "me" && second === "access-reviews") {
    return { paths: [`${API}/me/access-reviews`, `${platformPath}/access-reviews`, `${platformPath}/users`, `${platformPath}/workspaces`, `${API}/workspaces`, `${platformPath}/key-safety`, `${API}/me/keys`, `${API}/me/notifications`], session: true };
  }
  if (root === "me" && second === "sessions") {
    return { paths: [`${API}/me/sessions`], session: false };
  }

  return { paths: path.startsWith(`${API}/`) ? [path] : [], session: false };
}

/** Merges invalidation targets across one or more written paths plus optional explicit overrides. */
export function resolveInvalidation(
  writtenPaths: readonly string[],
  explicit?: { paths?: readonly string[]; session?: boolean },
): InvalidationTarget {
  const paths = new Set<string>(explicit?.paths ?? []);
  let session = false;
  for (const path of writtenPaths) {
    const target = invalidationForWritePath(path);
    if (!explicit?.paths) {
      for (const prefix of target.paths) paths.add(prefix);
    }
    if (target.session) session = true;
  }
  if (explicit?.session !== undefined) session = explicit.session;
  return { paths: [...paths], session };
}

/** Invalidates the resolved API path prefixes and, only when needed, `["session"]`. */
export async function applyInvalidation(client: QueryClient, target: InvalidationTarget): Promise<void> {
  const tasks: Promise<void>[] = [];
  if (target.paths.length > 0) tasks.push(invalidateApiPaths(client, target.paths));
  if (target.session) tasks.push(client.invalidateQueries({ queryKey: ["session"] }));
  await Promise.all(tasks);
}
