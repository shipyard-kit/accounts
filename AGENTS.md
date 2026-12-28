# Repository Agent Guide

Default local skill references for this repository:

- Release traceability: [skills/release-traceability/SKILL.md](skills/release-traceability/SKILL.md)

## Default Rule

For any change related to CI/CD, image tags, deployment contracts, release validation, or runtime version reporting, follow the release traceability skill above as the default repository policy.

## What This Means

- Treat `service_image_ref` as the single source of truth for release identity.
- Keep commit traceability tied to full `GITHUB_SHA`.
- Ensure deploy uses prebuilt images rather than building on the target host.
- Ensure `/api/ping` and validate both report and verify the same runtime image-derived version data.

## SDK boundary

Follow the [shared SDK boundary](https://github.com/shipyard-products/xworkspace-core-skills/blob/main/skills/engineering-standards/references/vendor-neutral-sdk-boundary.md). Keep vendor SDKs out of core builds, including transitive links and runtime loaders. Only a separately packaged, optional FluxGate extension may depend on one.

Use OpenTelemetry/OTLP for in-process HTTP, SQL and async tracing, and OpenFeature/OFREP for flags. Verify normal and `-tags no_apm` builds, runtime disable, context propagation and the linked modules of both binaries. Do not change SQL snapshot checksums to accommodate instrumentation.
