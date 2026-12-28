### Changed

- AB#11827: the CI pipeline pins the template alias of the release pull request step to `tpl-v1.24.0` (was `tpl-v1.22.0`), so a release tag opens a release pull request only with fragments that are on main and not yet deleted by an open release pull request (octo-pipeline-templates #101).
