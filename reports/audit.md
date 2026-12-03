# Dataset audit (source = kaggle)

Rows: **636,615**  |  malicious share: **33.4%**

## Class distribution

| label_class   |   rows |   share |
|:--------------|-------:|--------:|
| benign        | 423879 |   0.666 |
| defacement    |  95285 |   0.15  |
| phishing      |  93810 |   0.147 |
| malware       |  23641 |   0.037 |

## Basic profile by binary label (0 = benign, 1 = malicious)

|   label |   had_scheme |   is_https |   url_len |   path_len |   path_depth |   query_len |   has_ip_host |   kw_count |
|--------:|-------------:|-----------:|----------:|-----------:|-------------:|------------:|--------------:|-----------:|
|       0 |        0.083 |      0.005 |    57.615 |     32.339 |        2.21  |       7.769 |         0     |      0.142 |
|       1 |        0.669 |      0.064 |    63.892 |     20.886 |        1.781 |      19.114 |         0.057 |      0.092 |

## Single-feature separability (ROC-AUC; 0.5 = useless, 1.0 / 0.0 = perfect separator)

| feature      |   auc |   strength |
|:-------------|------:|-----------:|
| had_scheme   | 0.793 |      0.586 |
| n_dots       | 0.741 |      0.481 |
| n_special    | 0.697 |      0.394 |
| n_subdomains | 0.692 |      0.384 |
| path_len     | 0.357 |      0.285 |
| host_len     | 0.63  |      0.26  |
| path_depth   | 0.409 |      0.182 |
| n_params     | 0.579 |      0.159 |
| query_len    | 0.573 |      0.147 |
| n_hyphens    | 0.446 |      0.108 |
| host_hyphens | 0.548 |      0.096 |
| url_len      | 0.542 |      0.084 |

No single feature separates the classes above 0.9 AUC.

## Top TLDs by class share (malicious vs benign)

| tld   |     0 |     1 |   gap |
|:------|------:|------:|------:|
| com   | 0.724 | 0.397 | 0.327 |
| de    | 0.003 | 0.057 | 0.054 |
| nl    | 0.001 | 0.031 | 0.03  |
| org   | 0.088 | 0.062 | 0.026 |
| br    | 0.005 | 0.03  | 0.025 |
| it    | 0.002 | 0.022 | 0.02  |
| ca    | 0.023 | 0.005 | 0.018 |
| au    | 0.004 | 0.021 | 0.017 |
| uk    | 0.013 | 0.029 | 0.016 |
| jp    | 0.002 | 0.016 | 0.014 |
