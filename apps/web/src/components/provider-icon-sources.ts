/*
 * Vendored Lobe Icons SVG sources (MIT; see src/assets/provider-icons/PROVENANCE.md).
 * Kept in a dedicated dynamically imported module so routes that never render
 * provider or lab logos do not download these raw SVGs in the initial bundle.
 */
export const providerIconSources = import.meta.glob<string>("../assets/provider-icons/*.svg", {
  query: "?raw",
  import: "default",
  eager: true,
});
