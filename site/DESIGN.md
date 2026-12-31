# ZenPeek Site Design

`site/index.html` is one self-contained page. It has no build step, no external fonts or scripts, and works offline.

## Color

| Role | Paper Light | Lab Dark |
| :--- | :--- | :--- |
| Page | `#F5F4EE` | `#111214` |
| Card | `#ECEAE1` | `#171A1E` |
| Control | `#FAF9F5` | `#1D2127` |
| 1px border | `#D8D5CA` | `#282D34` |
| Primary ink | `#141615` | `#E6EDF3` |
| Secondary ink | `#565E66` | `#9198A1` |
| Accent | `#1E6B24` Forest Green | `#B8F23A` Signal Lime |

- The accent marks four things only: the selected option, `zpeek` bars, hazard codes, and focus rings or confirmations.
- Comparison bars use a neutral gray (`#A5A79F` light, `#4B535E` dark).
- No gradients, glow, blur, or second accent color.
- The theme follows `prefers-color-scheme` and is set before first paint. The header button overrides it and saves the choice in `localStorage` as `zenpeek-theme`.

## Type

- Text: `Inter`, `Adwaita Sans`, then the system font. Headings use tight tracking.
- Commands and output: `JetBrains Mono`, then the system monospace font.
- Numbers use tabular figures.

## Layout and touch

- No sideways page scroll from `320px` to `1440px`. Wide output scrolls inside its own box, and wraps on phones.
- Every button, input, and navigation link is at least `44px` tall and wide. Links inside sentences are the exception.
- Inputs use `16px` text so phones do not zoom in.
- Motion is limited to short fades and bar growth, and is off when the system asks for reduced motion.

## Writing

- No em dashes or en dashes. Use commas, colons, parentheses, or periods.
- Best-case speedups say "up to".
- State trade-offs plainly. On the 512 MiB CSV full pass, `zpeek --full` finishes faster in wall time (240 ms vs 366 ms, 187 ms idle) and uses 4x less CPU, while `DuckDB SUMMARIZE` also computes quartiles and standard deviation.
- State the format boundary plainly: PDFs and Office documents are refused on purpose.

## Interactive parts

1. **Install bar.** Five install methods, a copy button, and an inline confirmation.
2. **Dataset explorer.** Four datasets, each with `--llm`, `--json`, and `diff` output. The text is real output from `zpeek` 0.1.0, stored in the `captures` block. Capture it again when the output format changes, and never write it by hand. The only edits are dashes shown as colons and indented JSON.
3. **Benchmark switcher.** Five workloads with time, memory, and (for the CSV pass) CPU. Numbers must match `docs/BENCHMARKS.md`.
4. **File name checker.** Follows the order of `classify_file_format` in `src/hazards.rs`, using the name only.
