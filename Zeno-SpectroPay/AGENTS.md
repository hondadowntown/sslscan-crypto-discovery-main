# ZENO development

- Call the product ZENO and the capture component ACE (Architectural Capture & Exploration). A Firewalk is a dated session.
- ACE canvases are the primary authoring interface. Registers are read-only projections, not separately populated datasets.
- Use one canonical model with stable IDs for elements, relationships, scope memberships, questions and evidence links.
- Scope reuse must not clone a shared element. Never merge elements only because their names match.
- Domain and architecture level are separate dimensions.
- Preserve source provenance and distinguish declared design, confirmed evidence and uncertain interpretation.
- Discovery points are proposed verification needs. Do not imply deployed sensors or measured coverage.
- Separate model meaning from view layout. Keep ordinary updates deterministic and independent of LLM calls.
- Do not introduce live discovery, risk scores or approval claims without implementing and checking them.
- Keep local databases, private client evidence and dependency directories out of Git.
- Check changes using TypeScript, Node tests (npm test), the six-screen render check and the build.
- This is a local prototype. Do not publish or provision GCP resources unless requested.
- Always use the original frontend/public/zeno-logo.webp for the top-left brand. Keep the full wordmark and Post Quantum Clarity tagline on desktop. Use the emblem in the collapsed sidebar.
