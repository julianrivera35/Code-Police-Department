# Coverage matrix

The review must not depend on what you happen to notice. Before writing the report, go through **every id** of `references/checklist.md` and fill the matrix, within the mode's reading budget (fast mode: about 2,000 lines). This step is where most logic problems (sessions, enumeration, access control) are found.

## How to fill it

Write it to `code-police-out/cobertura.md` (named in the user's language), or as an appendix of the report if you cannot write files. Keep it compact: **one line per checklist id**, no table, no prose:

```
AU2 · H4 · auth.py:63-68 · remember-me no revocado al salir
AU4 · H5 · auth.py:27 · el registro dice "ya existe"
AC4 · no aplica · sin CORS ni API con cookies
IN1 · ok · reports.py:40-88 · valores enlazados, columna de orden de lista fija
AC1 · ok · surface: 90 de 110 rutas con chequeo de dueño; leídas las 4 marcadas
```

- **ok**: you looked (a match or route in the brief, or code you opened) and it is fine. Name where.
- **Hn**: it is a problem; it becomes (or joins) a finding.
- **no aplica**: the project does not have that feature. Say why in a few words.
- **pendiente**: only in fast mode, when the reading budget ran out before it could be decided. List these in the report as not verified.
- These four words are fixed (they are counted), whatever the user's language; the rest of each line is in the user's language.
- Never leave an id out. "Probably fine" is not a result: look, or mark it *possible* in a finding.

## Previous findings

If a previous report exists (yours or the user's), every finding in it is re-checked as part of the matrix: add a row per previous finding with its current state (still present / fixed / no longer applicable). A new review must never silently lose something an earlier one found.

## In the report

Add one line to the summary: how many ids were checked, not applicable, with a finding and pending (e.g. "Cobertura: 41 revisados, 9 no aplican, 7 con hallazgo, 0 pendientes").
