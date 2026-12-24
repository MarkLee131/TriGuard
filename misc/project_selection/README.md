# Project selection (RQ4, RQ5)

We chose actively maintained projects so that maintainers can check our findings:

| Step | Criterion | #Java | #C/C++ |
|---|---|---|---|
| Candidates | Java projects with advisories in GHSA; C/C++ projects in OSS-Fuzz | 1,388 | 559 |
| Active | Commits in the last 3 months | 159 | 188 |
| Kept | Random samples; builds successfully and produces SAST warnings | 10 | 10 |

We also add [`redis`](https://github.com/redis/redis), widely used infrastructure software with
77.5k GitHub stars, so the C/C++ evaluation has 11 projects.

The projects after the Active step:

- [`java-projects-list-active.csv`](java-projects-list-active.csv): 159 Java projects with
  GitHub Security Advisories (GHSA). Columns: repository, URL, stars, forks, language, archived
  flag, advisory and CVE counts, the number of critical and high-severity advisories, the
  number of Maven packages the advisories cover, and some of those packages.
- [`oss-fuzz-c-cpp-projects-active188.csv`](oss-fuzz-c-cpp-projects-active188.csv): 188 C/C++
  projects in OSS-Fuzz. Columns: OSS-Fuzz project name, language, main repository, stars, and
  the GitHub repository used for the activity check.
- [`cpp_projects.json`](cpp_projects.json): the 11 C/C++ projects of the evaluation: repository,
  version or commit, and the vendored paths excluded from the analysis
  (`scripts/run_realworld.py --hygiene-json`).
