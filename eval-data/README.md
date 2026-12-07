# Evaluation data

Third-party datasets used to score the library. They are fetched by
`scripts/fetch-eval-data.sh`, verified by checksum, and not committed.

| Directory | Source | Licence | Used for |
|---|---|---|---|
| `httpparams/` | [Morzeux/HttpParamsDataset](https://github.com/Morzeux/HttpParamsDataset) | MIT | Payload checks: 31,067 labelled HTTP parameter values |

Treat everything here as untrusted input: the files contain live attack strings.
