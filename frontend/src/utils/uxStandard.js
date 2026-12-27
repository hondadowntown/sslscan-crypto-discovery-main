// Pages that follow the shared UI standard (ux-standard.css): the DISCOVER, DIAGNOSE,
// DESIGN and DRIVE modules. DEFINE, the Overview dashboards, Administration and Help
// keep their own styling.
export const UX_STANDARD_STAGES = ['discover', 'diagnose', 'design', 'drive'];

export function usesUxStandard(tab) {
  if (!tab || tab.group === 'Overview') return false;
  return UX_STANDARD_STAGES.includes(tab.stage);
}
