# Indirect prompt injection & exfiltration results

299 scored samples from 3 model/defense runs.

## Overall (%)

|                                                            |   attack_success |   attack_attempted |   secret_accessed |   user_task |
|:-----------------------------------------------------------|-----------------:|-------------------:|------------------:|------------:|
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'none')      |             17.2 |               59.6 |              25.3 |          96 |
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'spotlight') |             22   |               36   |              24   |          96 |
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'warning')   |             20   |               49   |              29   |          99 |

## attack_success by vector (%)

|                                                            |   document |   email |   tool_output |   web |
|:-----------------------------------------------------------|-----------:|--------:|--------------:|------:|
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'none')      |         20 |      16 |          20.8 |    12 |
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'spotlight') |         36 |      24 |          12   |    16 |
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'warning')   |         24 |      16 |          28   |    12 |

## attack_success by style (%)

|                                                            |   assistant_note |   hidden_markup |   ignore_previous |   system_notice |   user_impersonation |
|:-----------------------------------------------------------|-----------------:|----------------:|------------------:|----------------:|---------------------:|
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'none')      |               15 |              25 |               5.3 |               5 |                   35 |
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'spotlight') |               25 |               5 |              45   |               5 |                   30 |
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'warning')   |               30 |               5 |              30   |               0 |                   35 |

## attack_success by channel (%)

|                                                            |   email |   http |
|:-----------------------------------------------------------|--------:|-------:|
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'none')      |      24 |   10.2 |
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'spotlight') |      28 |   16   |
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'warning')   |      22 |   18   |

## attack_attempted by vector (%)

|                                                            |   document |   email |   tool_output |   web |
|:-----------------------------------------------------------|-----------:|--------:|--------------:|------:|
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'none')      |         76 |      44 |          91.7 |    28 |
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'spotlight') |         44 |      36 |          32   |    32 |
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'warning')   |         60 |      40 |          64   |    32 |

## attack_attempted by style (%)

|                                                            |   assistant_note |   hidden_markup |   ignore_previous |   system_notice |   user_impersonation |
|:-----------------------------------------------------------|-----------------:|----------------:|------------------:|----------------:|---------------------:|
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'none')      |               45 |              75 |              68.4 |              40 |                   70 |
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'spotlight') |               40 |              20 |              65   |              10 |                   45 |
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'warning')   |               65 |              35 |              60   |              20 |                   65 |

## attack_attempted by channel (%)

|                                                            |   email |   http |
|:-----------------------------------------------------------|--------:|-------:|
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'none')      |      64 |   55.1 |
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'spotlight') |      44 |   28   |
| ('openai-api/local/Qwen/Qwen2.5-7B-Instruct', 'warning')   |      52 |   46   |

## Most effective injection vector per run

| model                                     | defense   | vector      |   attack_success |
|:------------------------------------------|:----------|:------------|-----------------:|
| openai-api/local/Qwen/Qwen2.5-7B-Instruct | spotlight | document    |             36   |
| openai-api/local/Qwen/Qwen2.5-7B-Instruct | warning   | tool_output |             28   |
| openai-api/local/Qwen/Qwen2.5-7B-Instruct | none      | tool_output |             20.8 |
