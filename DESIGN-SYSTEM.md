# DockSec design system

DockSec has three presentation surfaces. The terminal helps someone decide what to fix, reports make a scan shareable, and the website explains how to use the tool. Each surface should make the scope, findings, and coverage gaps clear.

## Website

[Docusaurus global styles](website/src/css/custom.css) define the palette and shared tokens. [Component CSS modules](website/src/components/) define local layout and styling.

| Design element | Source and usage |
| --- | --- |
| Brand and themes | Use `--ifm-color-primary` and the theme-specific `--ds-surface*` tokens. Check changes in both light and dark mode. |
| Severity and status | Use semantic tokens such as `--ds-critical` and `--ds-clean` with visible labels. Reserve clean status for checks that completed. |
| Typography | Use the existing Docusaurus body and heading styles. Use `--ifm-font-family-monospace` for commands, code, and identifiers. |
| Layout | Follow the shared `ds-container`, `ds-section`, spacing, and radius tokens. Verify that command examples and tables work at narrow widths. |
| Components | Reuse [Hero](website/src/components/Hero.tsx), [Pillars](website/src/components/Pillars.tsx), [Integrate](website/src/components/Integrate.tsx), and [Terminal](website/src/components/Terminal.tsx) when extending the landing page and its examples. |

Keep keyboard focus visible. Give links and buttons descriptive labels, preserve heading order, and respect reduced-motion preferences. Check contrast for the actual foreground and background, including severity chips and muted text.

## Terminal and reports

- [Terminal output](docksec/output.py) and [console setup](docksec/console.py) own the Rich styles. Keep warnings and errors visible in quiet mode. Verify changes with `--no-color` and `NO_COLOR=1`. Keep machine-readable stdout usable under `--json`.
- [HTML reports](docksec/templates/report.html.j2) and [PDF reports](docksec/report_generator.py) use the shared finding model. Use consistent severity and coverage labels across both. Keep tables readable and make it clear when a finding list or section is truncated.
- Use text as well as color to communicate severity and coverage. Keep assessment states distinct from severity and priority. A skipped scanner or missing input remains a coverage gap, even if the displayed finding count is zero.
- Use plain English and put the proposed fix next to the evidence that supports it. Label estimated impact as an estimate. Use actual, dated scan output for examples that quote counts, scores, or timings.

For website changes, run `npm ci`, `npm run typecheck`, and `npm run build` from [website/](website/). For CLI or report changes, check [the golden tests](tests/test_golden_output.py), [report tests](tests/test_report_generator.py), and the relevant [end-to-end QA cases](qa/).
