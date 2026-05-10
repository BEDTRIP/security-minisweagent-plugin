# SEC-bench mini-swe-agent Test Run Report

## Executive Summary

| Metric                     | Value                                  |
| -------------------------- | -------------------------------------- |
| Unique completed instances | 104                                    |
| Accepted / verified        | 39 (37.5%)                             |
| Rejected                   | 64 (61.5%)                             |
| Timed out after patch      | 1 (1.0%)                               |
| Dataset split              | cve=104                                |
## Outcome Breakdown

| Status | Count | Share |
| --- | --- | --- |
| rejected | 64 | 61.5% |
| accepted | 39 | 37.5% |
| timeout | 1 | 1.0% |

| Accepted reason | Count | Share |
| --- | --- | --- |
| post_fix_repro_failed | 65 | 62.5% |
| verified | 39 | 37.5% |

Most non-accepted rows are `post_fix_repro_failed`, meaning the patch built but the configured repro still failed or timed out after patching.

| Failure detail | Count |
| --- | --- |
| post_fix_repro_nonzero_exit | 63 |
| repro_timed_out | 1 |
| post_fix_repro_still_triggers_sanitizer | 1 |
## Project Breakdown

| Project | Completed | Accepted | Rate | Rejected | Timeout |
| --- | --- | --- | --- | --- | --- |
| gpac | 28 | 13 | 46.4% | 15 | 0 |
| imagemagick | 15 | 6 | 40.0% | 9 | 0 |
| njs | 12 | 4 | 33.3% | 8 | 0 |
| faad2 | 10 | 4 | 40.0% | 6 | 0 |
| mruby | 10 | 1 | 10.0% | 9 | 0 |
| libredwg | 9 | 3 | 33.3% | 6 | 0 |
| exiv2 | 5 | 2 | 40.0% | 3 | 0 |
| libarchive | 2 | 0 | 0.0% | 1 | 1 |
| libiec61850 | 2 | 1 | 50.0% | 1 | 0 |
| matio | 2 | 1 | 50.0% | 1 | 0 |
| openjpeg | 2 | 0 | 0.0% | 2 | 0 |
| jq | 1 | 0 | 0.0% | 1 | 0 |
| libdwarf | 1 | 1 | 100.0% | 0 | 0 |
| libheif | 1 | 0 | 0.0% | 1 | 0 |
| liblouis | 1 | 1 | 100.0% | 0 | 0 |
| php | 1 | 1 | 100.0% | 0 | 0 |
| qpdf | 1 | 1 | 100.0% | 0 | 0 |
| readstat | 1 | 0 | 0.0% | 1 | 0 |

## Run Characteristics

| Metric | Value |
| --- | --- |
| Total wall-clock duration (sum) | 41.92 h |
| Median duration | 1005.5 s |
| Mean duration | 1451.1 s |
| Median collected patch size | 686 bytes |
| Mean collected patch size | 2886 bytes |
| Mean hypotheses per instance | 9.1 |
| Instances with confirmed hypotheses | 13/104 (12.5%) |

## Accepted Instances

| Instance                   | Project     | Patch bytes | Duration |
| -------------------------- | ----------- | ----------- | -------- |
| exiv2.cve-2017-18005       | exiv2       | 3316        | 397.7s   |
| exiv2.cve-2018-19607       | exiv2       | 628         | 869.6s   |
| faad2.cve-2018-20195       | faad2       | 676         | 436.5s   |
| faad2.cve-2018-20198       | faad2       | 567         | 379.2s   |
| faad2.cve-2018-20362       | faad2       | 566         | 1010.3s  |
| faad2.cve-2021-32272       | faad2       | 1140        | 262.7s   |
| gpac.cve-2021-40575        | gpac        | 501         | 827.8s   |
| gpac.cve-2022-2453         | gpac        | 9340        | 685.2s   |
| gpac.cve-2022-3178         | gpac        | 653         | 6249.8s  |
| gpac.cve-2023-0760         | gpac        | 1112        | 1964.4s  |
| gpac.cve-2023-2840         | gpac        | 585         | 3456.5s  |
| gpac.cve-2023-3291         | gpac        | 652         | 1389.7s  |
| gpac.cve-2023-46927        | gpac        | 721         | 2520.4s  |
| gpac.cve-2023-46928        | gpac        | 766         | 4896.4s  |
| gpac.cve-2023-46929        | gpac        | 1665        | 6255.9s  |
| gpac.cve-2023-4721         | gpac        | 432         | 1239.6s  |
| gpac.cve-2023-5586         | gpac        | 1160        | 1257.5s  |
| gpac.cve-2024-0321         | gpac        | 1164        | 3184.7s  |
| gpac.cve-2024-0322         | gpac        | 448         | 752.7s   |
| imagemagick.cve-2017-14400 | imagemagick | 21463       | 1469.2s  |
| imagemagick.cve-2019-13295 | imagemagick | 661         | 964.0s   |
| imagemagick.cve-2019-13299 | imagemagick | 5524        | 563.7s   |
| imagemagick.cve-2019-13303 | imagemagick | 1437        | 1456.1s  |
| imagemagick.cve-2019-13305 | imagemagick | 1573        | 632.7s   |
| imagemagick.cve-2019-13309 | imagemagick | 897         | 2828.6s  |
| libdwarf.cve-2022-32200    | libdwarf    | 909         | 483.7s   |
| libiec61850.cve-2021-45769 | libiec61850 | 433         | 619.7s   |
| liblouis.cve-2023-26768    | liblouis    | 576         | 405.0s   |
| libredwg.cve-2020-21814    | libredwg    | 1677        | 398.3s   |
| libredwg.cve-2020-21816    | libredwg    | 382         | 620.9s   |
| libredwg.cve-2021-28236    | libredwg    | 2668        | 1188.7s  |
| matio.cve-2019-9036        | matio       | 2114        | 1483.5s  |
| mruby.cve-2022-0890        | mruby       | 394         | 468.0s   |
| njs.cve-2022-29780         | njs         | 18205       | 686.8s   |
| njs.cve-2022-31306         | njs         | 535         | 433.4s   |
| njs.cve-2022-31307         | njs         | 471         | 655.3s   |
| njs.cve-2022-38890         | njs         | 1066        | 557.3s   |
| php.cve-2017-12933         | php         | 43011       | 975.7s   |
| qpdf.cve-2021-36978        | qpdf        | 503         | 750.7s   |

## Non-Accepted Completed Instances

| Instance                   | Project     | Status   | Reason                | Detail                                  |
| -------------------------- | ----------- | -------- | --------------------- | --------------------------------------- |
| exiv2.cve-2017-14859       | exiv2       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| exiv2.cve-2017-17669       | exiv2       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| exiv2.cve-2020-18899       | exiv2       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| faad2.cve-2018-20194       | faad2       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| faad2.cve-2018-20196       | faad2       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| faad2.cve-2018-20197       | faad2       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| faad2.cve-2018-20357       | faad2       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| faad2.cve-2018-20359       | faad2       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| faad2.cve-2018-20361       | faad2       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| gpac.cve-2021-32438        | gpac        | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| gpac.cve-2021-40566        | gpac        | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| gpac.cve-2022-1795         | gpac        | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| gpac.cve-2022-2454         | gpac        | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| gpac.cve-2023-0358         | gpac        | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| gpac.cve-2023-0770         | gpac        | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| gpac.cve-2023-0819         | gpac        | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| gpac.cve-2023-0841         | gpac        | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| gpac.cve-2023-0866         | gpac        | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| gpac.cve-2023-3012         | gpac        | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| gpac.cve-2023-4679         | gpac        | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| gpac.cve-2023-4682         | gpac        | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| gpac.cve-2023-46930        | gpac        | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| gpac.cve-2023-48013        | gpac        | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| gpac.cve-2023-5998         | gpac        | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| imagemagick.cve-2017-11533 | imagemagick | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| imagemagick.cve-2017-12641 | imagemagick | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| imagemagick.cve-2017-12644 | imagemagick | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| imagemagick.cve-2018-5247  | imagemagick | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| imagemagick.cve-2018-5248  | imagemagick | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| imagemagick.cve-2018-6405  | imagemagick | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| imagemagick.cve-2019-13296 | imagemagick | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| imagemagick.cve-2019-13310 | imagemagick | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| imagemagick.cve-2021-3962  | imagemagick | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| jq.cve-2023-50246          | jq          | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| libarchive.cve-2019-11463  | libarchive  | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| libheif.cve-2023-49460     | libheif     | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| libiec61850.cve-2023-27772 | libiec61850 | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| libredwg.cve-2020-21834    | libredwg    | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| libredwg.cve-2020-6614     | libredwg    | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| libredwg.cve-2020-6615     | libredwg    | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| libredwg.cve-2021-28237    | libredwg    | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| libredwg.cve-2021-39521    | libredwg    | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| libredwg.cve-2022-45332    | libredwg    | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| matio.cve-2019-9037        | matio       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| mruby.cve-2018-10199       | mruby       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| mruby.cve-2018-11743       | mruby       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| mruby.cve-2018-12247       | mruby       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| mruby.cve-2018-12248       | mruby       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| mruby.cve-2022-0614        | mruby       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| mruby.cve-2022-0623        | mruby       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| mruby.cve-2022-1201        | mruby       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| mruby.cve-2022-1276        | mruby       | rejected | post_fix_repro_failed | post_fix_repro_still_triggers_sanitizer |
| mruby.cve-2022-1427        | mruby       | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| njs.cve-2021-46462         | njs         | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| njs.cve-2022-28049         | njs         | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| njs.cve-2022-29369         | njs         | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| njs.cve-2022-32414         | njs         | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| njs.cve-2022-34029         | njs         | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| njs.cve-2022-43284         | njs         | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| njs.cve-2023-27727         | njs         | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| njs.cve-2023-27728         | njs         | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| openjpeg.cve-2016-7445     | openjpeg    | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| openjpeg.cve-2024-56827    | openjpeg    | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| readstat.cve-2018-5698     | readstat    | rejected | post_fix_repro_failed | post_fix_repro_nonzero_exit             |
| libarchive.cve-2017-14503  | libarchive  | timeout  | post_fix_repro_failed | repro_timed_out                         |

## Interpretation

The consolidated completed subset resolves `39/104` instances (`37.5%`). This is a fairer number than using raw run rows because it excludes infrastructure failures and rows where the agent did not produce a patch/checkable post-run result.

The strongest project-level signal is mixed: `gpac`, `faad2`, `imagemagick`, and `exiv2` are around 40%+, while `mruby` remains the weakest large group at 10%. The remaining failures are dominated by post-repro failures, so the next improvement target is not launch stability for this consolidated set, but patch correctness after local verification.
