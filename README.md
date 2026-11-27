# OWASP Application Security Verification Standard (ASVS) Skill for Claude

A Claude skill that reviews code and guides implementation against the **[OWASP Application Security Verification Standard (ASVS) 5.0](https://github.com/OWASP/ASVS)**.

- All **345 requirements** across the 17 ASVS 5.0 chapters, bundled verbatim from the official `v5.0.0` release
- **Level-scoped reviews** (L1 / L2 / L3) with a code-pattern → requirement quick map
- A small **lookup script** so Claude cites exact, verified requirement IDs instead of recalling them from memory (ASVS 5.0 renumbered everything from 4.0.3)
- A consistent **report format**: findings with `v5.0.0-x.y.z` IDs, file:line, fixes, plus requirements that can't be verified from code

## Install

### Claude Code (plugin)

```bash
claude plugin marketplace add selimozbas/asvs-claude-skill
```

```bash
claude plugin install owasp-application-security-verification-standard@owasp-application-security-verification-standard
```

#### Upgrading from `asvs` (v1.0.x)

The plugin was renamed from `asvs` to `owasp-application-security-verification-standard`. Remove the old install, then run the two commands above:

```bash
claude plugin uninstall asvs@asvs-claude-skill
```

```bash
claude plugin marketplace remove asvs-claude-skill
```

If you copied the skill manually before, also delete the old folder:

```bash
rm -rf ~/.claude/skills/asvs-review
```

### Claude Code (manual)

```bash
git clone https://github.com/selimozbas/asvs-claude-skill.git
```

```bash
cp -r asvs-claude-skill/skills/owasp-application-security-verification-standard ~/.claude/skills/
```

### Claude.ai / Claude Desktop

Zip the `skills/owasp-application-security-verification-standard` folder and upload it under **Settings → Capabilities → Skills**.

## Usage

Just ask; the skill triggers on ASVS and security-review requests:

- "Review `src/auth/` against ASVS Level 2"
- "Is this JWT handling ASVS compliant?"
- "Give me the ASVS L1 checklist for file uploads as CSV"
- "Implement password reset following ASVS 5.0"

### Lookup script

The script needs only Python 3.8+ and works standalone:

```bash
cd skills/owasp-application-security-verification-standard
python3 scripts/asvs_lookup.py --stats                      # counts per chapter and level
python3 scripts/asvs_lookup.py --id 8.2.2                   # one requirement
python3 scripts/asvs_lookup.py --chapter 6 --level 1        # V6 checklist, L1 only
python3 scripts/asvs_lookup.py --grep jwt --grep token      # keyword search
python3 scripts/asvs_lookup.py --level 2 --format csv > asvs-l2.csv
```

| Level | Requirements | Typical use |
| --- | ---: | --- |
| L1 | 70 | Baseline for every application |
| L2 | 253 (cumulative) | Most business applications |
| L3 | 345 (cumulative) | High-assurance / critical systems |

## Layout

```
.claude-plugin/            plugin + marketplace manifests
skills/owasp-application-security-verification-standard/
  SKILL.md                 workflow, level guide, quick map, report format
  scripts/asvs_lookup.py   requirement search / checklist export
  references/              official ASVS 5.0.0 chapters V1–V17 + crypto appendix
```

## License and attribution

The ASVS requirement text in `skills/owasp-application-security-verification-standard/references/` is © OWASP Foundation, from [OWASP/ASVS](https://github.com/OWASP/ASVS) tag `v5.0.0`, used unmodified under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). This repository, including the skill instructions and script, is distributed under the same license (see [LICENSE](LICENSE)).

This is a community project and is not affiliated with or endorsed by OWASP.
