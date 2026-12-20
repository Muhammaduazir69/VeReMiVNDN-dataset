# Article scripts

`code/make_numbers.py` turns the released files into every number and table
macro of the v1.1 article; `figures/make_fig_results.py` draws its result
figures. Both read `datasets/` and `results/` relative to the repository root
(override with the `V11_*` environment variables) and write to `paper/generated/`.
