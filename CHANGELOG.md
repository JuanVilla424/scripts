## [1.1.26] - 2027-01-01

### Bug Fixes

- **core**: bump-year only rewrites footer and copyright lines

### Documentation

- **core**: state which lines bump-year rewrites (`patch candidate`)

## [1.1.25] - 2026-11-30

### Bug Fixes

- **core**: validate-commit refuses to amend while tracked changes are pending

### Chores

- **core**: promote the validate-commit amend guard through to main (`patch candidate`)
- **core**: remove ossf scorecard steps from ci

## [1.1.24] - 2026-11-21

### Bug Fixes

- **core**: apply security dependency updates and import cfb from its new cryptography module (`patch candidate`)
- **core**: validate the head commit message on pre-push instead of commit_editmsg
- **deps**: update pylint requirement from ^4.0.5 to ^4.0.6 (#133)
- **deps**: update pylint requirement from ^4.0.5 to ^4.0.6
- **deps**: update pre-commit requirement from ^4.0.0 to ^4.6.0 (#134)
- **deps**: update coverage requirement from ^7.2.5 to ^7.14.1 (#135)
- **deps**: update cryptography requirement from ^46.0.5 to ^49.0.0 (#136)
- **deps**: update pytest-mock requirement from >=3.11.0 to >=3.15.1 (#137)
- **core**: anchor bumpversion search so deps stay fixed
- **core**: anchor bumpversion search so deps stay fixed

### Chores

- **core**: bump crypto controller deps and use neutral test fixtures

### Other Changes

- ️ refactor(core): move account handover script to aws-scripts and stop tracking logs

## [1.1.23] - 2026-06-15

### Chores

- **core**: re-trigger promotion through to main (`patch candidate`)

## [1.1.22] - 2026-06-15

### Bug Fixes

- **deps**: split runtime and dev requirements and resolve requests advisory
- **core**: restage tracked changes and retry amend in version bump hook

### Chores

- **core**: promote release through to main (`patch candidate`)
- **core**: merge test into dev to resolve 1.1.21 promotion conflicts

## [1.1.21] - 2026-06-15

### Bug Fixes

- **core**: derive changelog versions from bump commits to close gaps (`patch candidate`)
- **core**: resolve key pair year rollover, formatter hook bugs and enforce 96 coverage gate
- **core**: handle existing tag gracefully in version-controller workflow
- **deps**: update setuptools requirement from ^82.0.0 to ^82.0.1 (#115)
- **deps**: update requests requirement from ^2.32.3 to ^2.34.2 (#114)
- **deps**: update bump2version requirement from ^1.0.0 to ^1.0.1 (#113)
- **deps**: update pytest requirement from ^8.3.1 to ^9.0.3 (#112)

## [1.1.20] - 2026-05-30

### Features

- **core**: add validate container names script for cloudformation templates (`patch candidate`)

### Bug Fixes

- **core**: use docker compose v2 plugin instead of deprecated docker-compose v1
- **core**: make fetch tags non-fatal in generate changelog hook

## [1.1.19] - 2026-03-03

### Bug Fixes

- **core**: add pull-requests write permission to version controller (`patch candidate`)

## [1.1.18] - 2026-03-03

### Features

- **core**: add inline release creation to version controller (`patch candidate`)

## [1.1.17] - 2026-03-03

### Bug Fixes

- **core**: use access token for tag push to trigger release workflow (`patch candidate`)

## [1.1.16] - 2026-03-03

### Features

- **core**: add inline release notes and update cicd workflows (`patch candidate`)

## [1.1.15] - 2026-03-03

### Bug Fixes

- **core**: remove unreleased section to prevent hook conflicts during push (`patch candidate`)
- **core**: fix changelog generator incremental update, noise filter, tag dates and optional keywords (`patch candidate`)
- **deps**: update pylint requirement from ^3.3.0 to ^4.0.5 (#96)
- **deps**: update cryptography requirement from ^45.0.4 to ^46.0.5 (#95)
- **deps**: update setuptools requirement from ^80.9.0 to ^82.0.0 (#94)
- **deps**: update black requirement from ^25.1.0 to ^26.1.0 (#92)
- **deps**: update certifi requirement from ^2025.1.31 to ^2026.1.4 (#91)
- **deps**: update pylint requirement from ^3.3.0 to ^4.0.5
- **deps**: update cryptography requirement from ^45.0.4 to ^46.0.5
- **deps**: update setuptools requirement from ^80.9.0 to ^82.0.0
- **deps**: update black requirement from ^25.1.0 to ^26.1.0
- **deps**: update certifi requirement from ^2025.1.31 to ^2026.1.4
- **deps**: update cryptography requirement from ^44.0.0 to ^45.0.4 (#78)
- **deps**: update requests requirement from ~=2.32.3 to ~=2.32.4 (#77)
- **deps**: update setuptools requirement from ^78.1.0 to ^80.9.0 (#76)
- **deps**: update cryptography requirement from ^44.0.0 to ^45.0.4
- **deps**: update requests requirement from ~=2.32.3 to ~=2.32.4
- **deps**: update setuptools requirement from ^78.1.0 to ^80.9.0

### Chores

- **core**: restrict file-modifying hooks to pre-commit stage only (`patch candidate`)

## [1.1.14] - 2025-04-06

### Bug Fixes

- **core**: deps update (`patch candidate`)

### Other Changes

- deps: update setuptools requirement from ^75.2.0 to ^78.1.0 (#64)
- deps: update isort requirement from ^5.12.0 to ^6.0.1 (#61)
- deps: update certifi requirement from ^2024.8.30 to ^2025.1.31 (#60)
- deps: update black requirement from ^24.3.0 to ^25.1.0 (#59)
- deps: update setuptools requirement from ^75.2.0 to ^78.1.0
- deps: update isort requirement from ^5.12.0 to ^6.0.1
- deps: update certifi requirement from ^2024.8.30 to ^2025.1.31
- deps: update black requirement from ^24.3.0 to ^25.1.0

## [1.1.13] - 2025-01-07

### Documentation

- **core**: bump year version (`patch candidate`)

## [1.1.12] - 2025-01-07

### Documentation

- **core**: bump year version (`patch candidate`)

## [1.1.11] - 2025-01-07

### Chores

- **core**: bump year version (`patch candidate`)

## [1.1.10] - 2024-11-07

### Styles

- **core**: fixed md files (`patch candidate`)
- **core**: fixed license
- **core**: fixed license
- **core**: fixed license
- **core**: fixed readme
- **core**: fixed readme and license

### Other Changes

- deps: update pytest-cov requirement from ^5.0.0 to ^6.0.0 (#45)
- deps: update pytest-cov requirement from ^5.0.0 to ^6.0.0
- Update CNAME
- Update CNAME
- Create CNAME

## [1.1.9] - 2024-10-29

### Features

- **core**: added crypto controller (`patch candidate`)
- **core**: added crypto controller times on debug
- **core**: added crypto controller validation status and timestamp
- **core**: added status verify on crypto controller

### Bug Fixes

- **core**: fixed crypto controller logging levels
- **core**: fixed crypto controller expiration years

### Styles

- **core**: fixed crypto_controller readme
- **core**: fixed crypto_controller readme
- **core**: visual changes on readme, local env

## [1.1.8] - 2024-10-27

### Styles

- **core**: added kofi (`patch candidate`)

## [1.1.7] - 2024-10-27

### Features

- **core**: refactored init security config script (`patch candidate`)

## [1.1.6] - 2024-10-27

### Features

- **core**: icons parse (`patch candidate`)
- **core**: icons parse (`patch candidate`)
- **core**: icons parse (`patch candidate`)
- **core**: icons parse (`patch candidate`)

## [1.1.2] - 2024-10-27

### Bug Fixes

- **core**: fix commit icons and commit regex validation (`patch candidate`)

## [1.1.1] - 2024-10-27

### Features

- **core**: fix commit icons and commit regex validation (`patch candidate`)

## [1.1.0] - 2024-10-27

### Features

- **core**: added commit icons and commit regex validation (`minor candidate`)

### Chores

- **core**: test icons
- **core**: test icons

## [1.0.19] - 2024-10-27

### Chores

- **core**: test icons (`patch candidate`)

## [1.0.18] - 2024-10-27

### Chores

- **core**: test icons (`patch candidate`)
- **core**: test icons
- **core**: test icons flow

## [1.0.17] - 2024-10-27

### Chores

- **core**: test icons flow (`patch candidate`)

## [1.0.14] - 2024-10-27

### Chores

- **core**: test version controller (`patch candidate`)

## [1.0.13] - 2024-10-27

### Chores

- **core**: test bump commit msg version (`patch candidate`)
- **core**: test bump commit msg version (`patch candidate`)
- **core**: test bump commit msg version (`patch candidate`)
- **core**: test bump commit msg version (`patch candidate`)
- **core**: test bump commit msg version (`patch candidate`)
- **core**: test bump commit msg version (`patch candidate`)
- **core**: test bump commit msg version (`patch candidate`)
- **core**: test bump commit msg version (`patch candidate`)
- **core**: test bump commit msg version (`patch candidate`)
- **core**: test bump commit msg version (`patch candidate`)
- **core**: test bump commit msg version (`patch candidate`)
- **style**: test bump version msg (`patch candidate`)
- **style**: test bump version msg (`patch candidate`)
- **style**: test bump version msg (`patch candidate`)

### Other Changes

- ðŸ”§ chore(core): test bump commit msg version [patch candidate]

## [1.0.10] - 2024-10-26

### Chores

- **style**: fixed bump year flow (`patch candidate`)

## [1.0.9] - 2024-10-26

### Chores

- **style**: fixed bump year flow (`patch candidate`)
- **core**: added crypto controller

## [1.0.8] - 2024-10-23

### Styles

- **core**: fixed confs (`patch candidate`)

## [1.0.7] - 2024-10-23

### Styles

- **core**: fixed confs (`patch candidate`)

## [1.0.6] - 2024-10-23

### Styles

- **core**: fixed confs (`patch candidate`)

## [1.0.5] - 2024-10-23

### Styles

- **core**: fixed confs (`patch candidate`)

## [1.0.4] - 2024-10-23

### Styles

- **core**: fixed confs (`patch candidate`)

## [1.0.3] - 2024-10-23

### Styles

- **core**: added readme file (`patch candidate`)

## [1.0.2] - 2024-10-23

### Styles

- **core**: added readme file (`patch candidate`)
- **core**: added readme file

## [1.0.1] - 2024-10-23

### Features

- **core**: add cicd flows (`patch candidate`)
- **core**: fix cicd flows
- **core**: added cicd flows
- added scripts

### Other Changes

- rebased scripts
- Initial commit
