# The PQB whitepaper

`whitepaper.tex` is the paper describing PQB (Post-Quantum Bitcoin), the construction the `pqb`
tool builds. The code it describes is research code.

## Build

You need [tectonic](https://tectonic-typesetting.github.io) and nothing else.

```console
$ ./build.sh                 # writes PQB.pdf (and whitepaper.log)
```

tectonic runs BibTeX and repeats passes itself. Its first run downloads the TeX bundle it needs;
later runs work from its cache. Set `TECTONIC=/path/to/tectonic` if it is not on `PATH`.

## Layout

| file | what |
|---|---|
| `whitepaper.tex` | the paper. The scheme's name is the macros `\scheme` and `\schemelong` near the top. The colour palette and shared TikZ styles are in the preamble |
| `refs.bib` | the bibliography |
| `figures/*.tex` | TikZ figures, `\input` by the paper (list below) |
| `PQB.pdf` | the compiled paper |

Figures, in order: `threat` (Shor vs Grover), `hors` (the HORS idea), `keyrecovery` (fixed
signature plus transaction gives a key), `lottery` (the hash-to-DER puzzle), `timeline` (prior
work), `lockspend` (what is on chain for the locking transaction and the spending transaction), `addmul` (honest costs add, forger odds
multiply), `table` (one table, two rungs), `script` (script layout to scale), `pipeline` (the
three-stage spending transaction), `stage` (one stage), `attackcost` (honest vs forger cost), `costbreak` (hours
and dollars).

## Numbers

Every number in the paper traces to pqb's code, data and tests (for example
`pqb/src/pqb/data/published.json`, `fleet.py`, `tests/test_cloud.py`) or to the sources
cited in the paper. Some carry a `% src:` comment in the LaTeX source naming the file or
command they come from.
