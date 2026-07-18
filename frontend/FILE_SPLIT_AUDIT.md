# File split audit (frontend)

Generated on 2026-04-12.

## Scope and rule
- Checked all `*.js`, `*.jsx`, `*.ts`, `*.tsx`, `*.scss`, `*.css` files under `frontend/`.
- Excluded build/runtime artifacts: `node_modules/`, `dist/`.
- Practical threshold to split: **> 300 lines**.

## Split candidates (> 300 LOC)

1. `src/tabs/Vulns/index.jsx` — **643**
   - Suggested split:
     - `src/tabs/Vulns/components/VulnsFilters.jsx`
     - `src/tabs/Vulns/components/VulnsList.jsx`
     - `src/tabs/Vulns/components/VulnListRow.jsx`
     - `src/tabs/Vulns/hooks/useVulnsState.js`
     - keep `index.jsx` as composition/container only

2. `src/tabs/Sbom/index.jsx` — **511**
   - Suggested split:
     - `src/tabs/Sbom/components/SbomHeaderStats.jsx`
     - `src/tabs/Sbom/components/SbomPackageTable.jsx`
     - `src/tabs/Sbom/components/SbomFilters.jsx`
     - `src/tabs/Sbom/hooks/useSbomData.js`

3. `src/tabs/Vulns/plugins/reachability/inline.jsx` — **410**
   - Suggested split:
     - `src/tabs/Vulns/plugins/reachability/components/ReachabilitySummary.jsx`
     - `src/tabs/Vulns/plugins/reachability/components/FunctionMatchesTable.jsx`
     - `src/tabs/Vulns/plugins/reachability/hooks/useReachabilityState.js`

4. `src/pages/VulnsGlobal/_vulns.scss` — **371**
   - Suggested split:
     - `src/pages/VulnsGlobal/styles/_list.scss`
     - `src/pages/VulnsGlobal/styles/_detail-panel.scss`
     - `src/pages/VulnsGlobal/styles/_chips.scss`

5. `src/pages/ProjectDetail/index.jsx` — **333**
   - Suggested split:
     - `src/pages/ProjectDetail/components/ProjectDetailHeader.jsx`
     - `src/pages/ProjectDetail/components/ProjectMetricsBar.jsx`
     - `src/pages/ProjectDetail/hooks/useProjectDetailData.js`

6. `src/store/projects.js` — **323**
   - Suggested split:
     - `src/store/projects/normalize.js`
     - `src/store/projects/selectors.js`
     - `src/store/projects/actions.js`

## Borderline (250-300 LOC)
- `src/components/VulnPanel/index.jsx` — 259
- `src/pages/VulnsGlobal/index.jsx` — 258

These are acceptable for now, but should be watched to avoid growth.

## Suggested execution order
1. `tabs/Vulns/index.jsx` (highest complexity + highest size)
2. `tabs/Sbom/index.jsx`
3. `tabs/Vulns/plugins/reachability/inline.jsx`
4. `store/projects.js`
5. styling split for `pages/VulnsGlobal/_vulns.scss`

## Acceptance criteria for each split
- Keep behavior unchanged.
- Keep each resulting file near or below 250-300 LOC.
- Run `npm run build` after each split batch.
