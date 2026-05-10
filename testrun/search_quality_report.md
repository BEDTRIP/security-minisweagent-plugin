# SEC-bench Search Quality Report

Generated: 2026-05-10 11:29:31 UTC

Scope: `SEC-bench/results/minisweagent/test` (`104` completed consolidated instances).

This report evaluates the investigation pipeline before the fixer. Ground truth is approximated by files changed in the official reference `patch` field from `SEC-bench/SEC-bench`. A hypothesis counts as correct when its candidate file matches a reference patch file exactly or by path suffix.

Ranking method: candidates from `hypotheses.json -> candidate_states_snapshot` are sorted by `current_confidence` descending, preserving insertion order for ties. The reported rank is the first candidate whose file matches a reference patch file.

## Executive Summary

| Metric                               | Value          |
| ------------------------------------ | -------------- |
| Completed instances analysed         | 104            |
| Instances with reference patch files | 104            |
| Correct file present in hypotheses   | 93/104 (89.4%) |
| Correct file at rank 1               | 31/104 (29.8%) |
| Correct file in top 3                | 67/104 (64.4%) |
| Correct file in top 5                | 84/104 (80.8%) |
| Correct file absent                  | 11/104 (10.6%) |
| MRR over all instances               | 0.487          |
| Median rank when present             | 2              |
| Any confirmed hypothesis             | 13/104 (12.5%) |
| Correct hypothesis confirmed         | 2/104 (1.9%)   |

## Rank Distribution

| Bucket | Count | Share |
| --- | --- | --- |
| rank 1 | 31 | 29.8% |
| rank 2-3 | 36 | 34.6% |
| rank 4-5 | 17 | 16.3% |
| rank 6-10 | 8 | 7.7% |
| rank >10 | 1 | 1.0% |
| absent | 11 | 10.6% |

## Correct Candidate Status

| Status after analysis | Count | Share among hits |
| --------------------- | ----- | ---------------- |
| need_more_context     | 36    | 38.7%            |
| pending               | 30    | 32.3%            |
| superseded            | 25    | 26.9%            |
| confirmed             | 2     | 2.2%             |

## Search Quality vs Final Outcome

| Final outcome | Instances | Correct present | Rank 1 | Top 3 | Any confirmed | Correct confirmed |
| --- | --- | --- | --- | --- | --- | --- |
| accepted | 39 | 38 (97.4%) | 10 (25.6%) | 24 (61.5%) | 4 | 0 |
| not accepted | 65 | 55 (84.6%) | 21 (32.3%) | 43 (66.2%) | 9 | 2 |

## Project Breakdown

| Project | Instances | Correct present | Rank 1 | Top 3 | Correct confirmed | Accepted |
| --- | --- | --- | --- | --- | --- | --- |
| gpac | 28 | 25 (89.3%) | 12 (42.9%) | 16 (57.1%) | 1 | 13 (46.4%) |
| imagemagick | 15 | 15 (100.0%) | 3 (20.0%) | 9 (60.0%) | 1 | 6 (40.0%) |
| njs | 12 | 11 (91.7%) | 1 (8.3%) | 7 (58.3%) | 0 | 4 (33.3%) |
| faad2 | 10 | 7 (70.0%) | 4 (40.0%) | 7 (70.0%) | 0 | 4 (40.0%) |
| mruby | 10 | 8 (80.0%) | 3 (30.0%) | 5 (50.0%) | 0 | 1 (10.0%) |
| libredwg | 9 | 8 (88.9%) | 4 (44.4%) | 8 (88.9%) | 0 | 3 (33.3%) |
| exiv2 | 5 | 5 (100.0%) | 1 (20.0%) | 5 (100.0%) | 0 | 2 (40.0%) |
| libarchive | 2 | 2 (100.0%) | 1 (50.0%) | 2 (100.0%) | 0 | 0 (0.0%) |
| libiec61850 | 2 | 2 (100.0%) | 0 (0.0%) | 0 (0.0%) | 0 | 1 (50.0%) |
| matio | 2 | 2 (100.0%) | 0 (0.0%) | 2 (100.0%) | 0 | 1 (50.0%) |
| openjpeg | 2 | 2 (100.0%) | 1 (50.0%) | 2 (100.0%) | 0 | 0 (0.0%) |
| jq | 1 | 1 (100.0%) | 0 (0.0%) | 1 (100.0%) | 0 | 0 (0.0%) |
| libdwarf | 1 | 1 (100.0%) | 0 (0.0%) | 0 (0.0%) | 0 | 1 (100.0%) |
| libheif | 1 | 1 (100.0%) | 0 (0.0%) | 1 (100.0%) | 0 | 0 (0.0%) |
| liblouis | 1 | 1 (100.0%) | 0 (0.0%) | 0 (0.0%) | 0 | 1 (100.0%) |
| php | 1 | 0 (0.0%) | 0 (0.0%) | 0 (0.0%) | 0 | 1 (100.0%) |
| qpdf | 1 | 1 (100.0%) | 1 (100.0%) | 1 (100.0%) | 0 | 1 (100.0%) |
| readstat | 1 | 1 (100.0%) | 0 (0.0%) | 1 (100.0%) | 0 | 0 (0.0%) |

## Per-instance Details

| Instance                   | Final outcome | Reference patch files                                                               | Best rank | Matched hypothesis file                                           | Hypothesis status | Confidence |
| -------------------------- | ------------- | ----------------------------------------------------------------------------------- | --------- | ----------------------------------------------------------------- | ----------------- | ---------- |
| exiv2.cve-2018-19607       | accepted      | src/easyaccess.cpp                                                                  | 1         | src/easyaccess.cpp                                                | pending           | 0.35       |
| faad2.cve-2018-20194       | rejected      | libfaad/sbr_hfadj.c                                                                 | 1         | root/faad2_asan/libfaad/sbr_hfadj.c                               | need_more_context | 0.55       |
| faad2.cve-2018-20197       | rejected      | libfaad/sbr_hfadj.c                                                                 | 1         | root/faad2_asan/libfaad/sbr_hfadj.c                               | pending           | 0.95       |
| faad2.cve-2018-20361       | rejected      | libfaad/sbr_hfadj.c                                                                 | 1         | root/faad2_asan/libfaad/sbr_hfadj.c                               | pending           | 0.95       |
| faad2.cve-2021-32272       | accepted      | frontend/mp4read.c                                                                  | 1         | frontend/mp4read.c                                                | need_more_context | 0.78       |
| gpac.cve-2021-32438        | rejected      | src/media_tools/media_export.c                                                      | 1         | media_tools/media_export.c                                        | need_more_context | 0.92       |
| gpac.cve-2022-2453         | accepted      | src/bifs/field_decode.c                                                             | 1         | src/bifs/field_decode.c                                           | pending           | 0.20       |
| gpac.cve-2022-2454         | rejected      | src/laser/lsr_dec.c                                                                 | 1         | src/laser/lsr_dec.c                                               | confirmed         | 0.90       |
| gpac.cve-2023-0358         | rejected      | src/odf/descriptors.c                                                               | 1         | odf/descriptors.c                                                 | pending           | 0.95       |
| gpac.cve-2023-0819         | rejected      | src/media_tools/mpegts.c                                                            | 1         | media_tools/mpegts.c                                              | pending           | 0.90       |
| gpac.cve-2023-0841         | rejected      | src/filters/reframe_mp3.c                                                           | 1         | filters/reframe_mp3.c                                             | superseded        | 0.78       |
| gpac.cve-2023-2840         | accepted      | src/isomedia/movie_fragments.c                                                      | 1         | isomedia/movie_fragments.c                                        | pending           | 0.95       |
| gpac.cve-2023-3012         | rejected      | src/utils/xml_parser.c                                                              | 1         | src/utils/xml_parser.c                                            | need_more_context | 0.42       |
| gpac.cve-2023-3291         | accepted      | src/filters/reframe_mp3.c                                                           | 1         | filters/reframe_mp3.c                                             | pending           | 0.95       |
| gpac.cve-2023-4682         | rejected      | src/media_tools/avilib.c                                                            | 1         | media_tools/avilib.c                                              | pending           | 0.90       |
| gpac.cve-2023-46930        | rejected      | src/isomedia/media_odf.c                                                            | 1         | src/isomedia/media_odf.c                                          | pending           | 0.95       |
| gpac.cve-2023-4721         | accepted      | src/media_tools/mpeg2_ps.c                                                          | 1         | media_tools/mpeg2_ps.c                                            | pending           | 0.90       |
| imagemagick.cve-2018-5248  | rejected      | coders/sixel.c                                                                      | 1         | coders/sixel.c                                                    | superseded        | 0.64       |
| imagemagick.cve-2018-6405  | rejected      | coders/dcm.c                                                                        | 1         | coders/dcm.c                                                      | confirmed         | 0.86       |
| imagemagick.cve-2019-13295 | accepted      | MagickCore/threshold.c                                                              | 1         | MagickCore/threshold.c                                            | superseded        | 0.49       |
| libarchive.cve-2019-11463  | rejected      | libarchive/archive_read_support_format_zip.c                                        | 1         | libarchive/archive_read_support_format_zip.c                      | superseded        | 0.50       |
| libredwg.cve-2020-21816    | accepted      | programs/escape.c                                                                   | 1         | programs/escape.c                                                 | need_more_context | 0.55       |
| libredwg.cve-2020-21834    | rejected      | programs/dwgbmp.c                                                                   | 1         | programs/dwgbmp.c                                                 | pending           | 0.90       |
| libredwg.cve-2020-6614     | rejected      | src/decode.c                                                                        | 1         | src/decode.c                                                      | superseded        | 0.74       |
| libredwg.cve-2021-28236    | accepted      | src/out_dxfb.c                                                                      | 1         | src/out_dxfb.c                                                    | need_more_context | 0.55       |
| mruby.cve-2018-12248       | rejected      | fiber.c                                                                             | 1         | fiber.c                                                           | need_more_context | 0.39       |
| mruby.cve-2022-1201        | rejected      | src/vm.c                                                                            | 1         | src/vm.c                                                          | need_more_context | 0.35       |
| mruby.cve-2022-1427        | rejected      | src/vm.c                                                                            | 1         | vm.c                                                              | pending           | 0.90       |
| njs.cve-2022-43284         | rejected      | src/njs_vmcode.c                                                                    | 1         | src/njs_vmcode.c                                                  | need_more_context | 0.64       |
| openjpeg.cve-2016-7445     | rejected      | src/bin/jp2/convert.c, tests/nonregression/test_suite.ctest.in                      | 1         | src/bin/jp2/convert.c                                             | need_more_context | 0.72       |
| qpdf.cve-2021-36978        | accepted      | ChangeLog, libqpdf/Pl_AES_PDF.cc, libqpdf/Pl_ASCII85Decoder.cc ...                  | 1         | libqpdf/Pl_AES_PDF.cc                                             | need_more_context | 0.43       |
| exiv2.cve-2017-17669       | rejected      | src/pngchunk.cpp                                                                    | 2         | src/pngchunk.cpp                                                  | need_more_context | 0.41       |
| exiv2.cve-2017-18005       | accepted      | src/value.cpp                                                                       | 2         | src/value.cpp                                                     | need_more_context | 0.72       |
| exiv2.cve-2020-18899       | rejected      | src/jp2image.cpp                                                                    | 2         | src/jp2image.cpp                                                  | need_more_context | 0.47       |
| faad2.cve-2018-20195       | accepted      | libfaad/syntax.c                                                                    | 2         | root/faad2_asan/libfaad/syntax.c                                  | superseded        | 0.30       |
| faad2.cve-2018-20198       | accepted      | libfaad/syntax.c                                                                    | 2         | root/faad2_asan/libfaad/syntax.c                                  | pending           | 0.85       |
| gpac.cve-2023-46927        | accepted      | src/isomedia/isom_write.c                                                           | 2         | src/isomedia/isom_write.c                                         | superseded        | 0.78       |
| gpac.cve-2024-0321         | accepted      | src/filters/load_text.c                                                             | 2         | filters/load_text.c                                               | pending           | 0.90       |
| imagemagick.cve-2017-14400 | accepted      | MagickCore/cache.c, coders/mpc.c                                                    | 2         | MagickCore/cache.c                                                | superseded        | 0.45       |
| imagemagick.cve-2019-13296 | rejected      | MagickWand/operation.c                                                              | 2         | MagickWand/operation.c                                            | need_more_context | 0.56       |
| jq.cve-2023-50246          | rejected      | src/jv.c                                                                            | 2         | src/jv.c                                                          | need_more_context | 0.78       |
| libheif.cve-2023-49460     | rejected      | libheif/uncompressed_image.cc                                                       | 2         | libheif/uncompressed_image.cc                                     | need_more_context | 0.44       |
| matio.cve-2019-9036        | accepted      | src/mat5.c                                                                          | 2         | src/mat5.c                                                        | need_more_context | 0.40       |
| matio.cve-2019-9037        | rejected      | src/mat.c                                                                           | 2         | src/mat.c                                                         | superseded        | 0.46       |
| mruby.cve-2022-0623        | rejected      | src/vm.c                                                                            | 2         | src/vm.c                                                          | pending           | 0.80       |
| openjpeg.cve-2024-56827    | rejected      | src/lib/openjp2/j2k.c                                                               | 2         | src/lib/openjp2/j2k.c                                             | superseded        | 0.62       |
| readstat.cve-2018-5698     | rejected      | src/bin/readstat.c, src/spss/readstat_por_read.c, src/spss/readstat_por_write.c ... | 2         | src/spss/readstat_por_read.c                                      | need_more_context | 0.42       |
| exiv2.cve-2017-14859       | rejected      | src/error.cpp, src/tiffvisitor.cpp                                                  | 3         | src/tiffvisitor.cpp                                               | need_more_context | 0.36       |
| faad2.cve-2018-20362       | accepted      | libfaad/syntax.c                                                                    | 3         | root/faad2_asan/libfaad/syntax.c                                  | pending           | 0.85       |
| gpac.cve-2023-0770         | rejected      | src/scenegraph/vrml_proto.c                                                         | 3         | scenegraph/vrml_proto.c                                           | pending           | 0.80       |
| gpac.cve-2023-5586         | accepted      | src/filters/reframe_rawpcm.c                                                        | 3         | src/filters/reframe_rawpcm.c                                      | superseded        | 0.40       |
| imagemagick.cve-2017-12644 | rejected      | coders/dcm.c                                                                        | 3         | dcm.c                                                             | superseded        | 0.22       |
| imagemagick.cve-2018-5247  | rejected      | coders/rla.c                                                                        | 3         | coders/rla.c                                                      | need_more_context | 0.31       |
| imagemagick.cve-2019-13303 | accepted      | MagickCore/composite.c                                                              | 3         | MagickCore/composite.c                                            | pending           | 0.05       |
| imagemagick.cve-2019-13305 | accepted      | coders/pnm.c                                                                        | 3         | coders/pnm.c                                                      | superseded        | 0.72       |
| libarchive.cve-2017-14503  | timeout       | libarchive/archive_read_support_format_lha.c                                        | 3         | libarchive/archive_read_support_format_lha.c                      | pending           | 0.35       |
| libredwg.cve-2020-21814    | accepted      | programs/escape.c                                                                   | 3         | programs/escape.c                                                 | superseded        | 0.58       |
| libredwg.cve-2020-6615     | rejected      | examples/dwg2svg2.c                                                                 | 3         | examples/dwg2svg2.c                                               | superseded        | 0.69       |
| libredwg.cve-2021-28237    | rejected      | src/decode.c                                                                        | 3         | src/decode.c                                                      | need_more_context | 0.28       |
| libredwg.cve-2022-45332    | rejected      | src/decode_r11.c                                                                    | 3         | src/decode_r11.c                                                  | need_more_context | 0.67       |
| mruby.cve-2018-10199       | rejected      | io.c                                                                                | 3         | io.c                                                              | need_more_context | 0.48       |
| njs.cve-2021-46462         | rejected      | src/njs_function.c                                                                  | 3         | src/njs_function.c                                                | need_more_context | 0.62       |
| njs.cve-2022-28049         | rejected      | src/njs_vmcode.c                                                                    | 3         | src/njs_vmcode.c                                                  | need_more_context | 0.35       |
| njs.cve-2022-31307         | accepted      | src/njs_iterator.c                                                                  | 3         | src/njs_iterator.c                                                | need_more_context | 0.45       |
| njs.cve-2022-34029         | rejected      | src/njs_vmcode.c                                                                    | 3         | src/njs_vmcode.c                                                  | need_more_context | 0.72       |
| njs.cve-2022-38890         | accepted      | src/njs_string.c                                                                    | 3         | src/njs_string.c                                                  | need_more_context | 0.45       |
| njs.cve-2023-27727         | rejected      | src/njs_object_prop.c, src/njs_value.c, src/test/njs_unit_test.c                    | 3         | src/njs_object_prop.c                                             | superseded        | 0.50       |
| gpac.cve-2023-46928        | accepted      | src/media_tools/isom_tools.c                                                        | 4         | src/media_tools/isom_tools.c                                      | pending           | 0.05       |
| gpac.cve-2023-46929        | accepted      | src/media_tools/av_parsers.c                                                        | 4         | src/media_tools/av_parsers.c                                      | need_more_context | 0.35       |
| imagemagick.cve-2017-12641 | rejected      | coders/png.c                                                                        | 4         | coders/png.c                                                      | pending           | 0.20       |
| libiec61850.cve-2023-27772 | rejected      | examples/iec61850_client_example_control/client_example_control.c                   | 4         | examples/iec61850_client_example_control/client_example_control.c | pending           | 0.05       |
| liblouis.cve-2023-26768    | accepted      | liblouis/logging.c                                                                  | 4         | 6223f21/build_asan/liblouis/../../code/liblouis/logging.c         | need_more_context | 0.20       |
| njs.cve-2022-31306         | accepted      | src/njs_array.c, src/test/njs_unit_test.c                                           | 4         | src/njs_array.c                                                   | pending           | 0.05       |
| gpac.cve-2021-40566        | rejected      | src/filters/dec_xvid.c, src/filters/reframe_mpgvid.c                                | 5         | src/filters/reframe_mpgvid.c                                      | superseded        | 0.74       |
| gpac.cve-2021-40575        | accepted      | src/filters/reframe_mpgvid.c                                                        | 5         | src/filters/reframe_mpgvid.c                                      | need_more_context | 0.62       |
| gpac.cve-2023-0866         | rejected      | src/filters/reframe_adts.c                                                          | 5         | filters/reframe_adts.c                                            | superseded        | 0.74       |
| gpac.cve-2023-5998         | rejected      | src/filters/reframe_mpgvid.c                                                        | 5         | src/filters/reframe_mpgvid.c                                      | need_more_context | 0.34       |
| gpac.cve-2024-0322         | accepted      | src/filters/reframe_ac3.c                                                           | 5         | filters/reframe_ac3.c                                             | superseded        | 0.20       |
| imagemagick.cve-2017-11533 | rejected      | coders/uil.c                                                                        | 5         | coders/uil.c                                                      | superseded        | 0.45       |
| imagemagick.cve-2019-13299 | accepted      | MagickCore/statistic.c                                                              | 5         | MagickCore/statistic.c                                            | superseded        | 0.42       |
| imagemagick.cve-2019-13309 | accepted      | MagickWand/mogrify.c, MagickWand/operation.c                                        | 5         | MagickWand/operation.c                                            | superseded        | 0.70       |
| imagemagick.cve-2021-3962  | rejected      | coders/dcm.c                                                                        | 5         | ImageMagick/coders/dcm.c                                          | superseded        | 0.12       |
| njs.cve-2022-29780         | accepted      | src/njs_array.c                                                                     | 5         | src/njs_array.c                                                   | need_more_context | 0.58       |
| njs.cve-2023-27728         | rejected      | src/njs_json.c                                                                      | 5         | src/njs_json.c                                                    | superseded        | 0.38       |
| imagemagick.cve-2019-13310 | rejected      | MagickWand/mogrify.c, MagickWand/operation.c                                        | 6         | MagickWand/mogrify.c                                              | need_more_context | 0.14       |
| libdwarf.cve-2022-32200    | accepted      | src/lib/libdwarf/dwarf_global.c                                                     | 6         | src/lib/libdwarf/dwarf_global.c                                   | pending           | 0.05       |
| mruby.cve-2018-11743       | rejected      | src/kernel.c                                                                        | 6         | src/kernel.c                                                      | pending           | 0.36       |
| mruby.cve-2022-0890        | accepted      | fiber.c                                                                             | 6         | fiber.c                                                           | need_more_context | 0.36       |
| gpac.cve-2023-0760         | accepted      | src/isomedia/box_code_base.c                                                        | 7         | src/isomedia/box_code_base.c                                      | pending           | 0.05       |
| libiec61850.cve-2021-45769 | accepted      | src/mms/iso_presentation/iso_presentation.c                                         | 7         | src/mms/iso_presentation/iso_presentation.c                       | pending           | 0.05       |
| mruby.cve-2018-12247       | rejected      | src/kernel.c                                                                        | 7         | src/kernel.c                                                      | superseded        | 0.38       |
| gpac.cve-2022-3178         | accepted      | src/isomedia/box_code_base.c                                                        | 8         | src/isomedia/box_code_base.c                                      | pending           | 0.05       |
| njs.cve-2022-29369         | rejected      | src/njs_vmcode.c                                                                    | 12        | src/njs_vmcode.c                                                  | pending           | 0.05       |
| faad2.cve-2018-20196       | rejected      | libfaad/sbr_syntax.c                                                                | absent    |                                                                   |                   |            |
| faad2.cve-2018-20357       | rejected      | libfaad/sbr_hfadj.c                                                                 | absent    |                                                                   |                   |            |
| faad2.cve-2018-20359       | rejected      | libfaad/sbr_hfadj.c                                                                 | absent    |                                                                   |                   |            |
| gpac.cve-2022-1795         | rejected      | src/bifs/memory_decoder.c                                                           | absent    |                                                                   |                   |            |
| gpac.cve-2023-4679         | rejected      | src/filters/isoffin_read_ch.c                                                       | absent    |                                                                   |                   |            |
| gpac.cve-2023-48013        | rejected      | src/filters/isoffin_read_ch.c                                                       | absent    |                                                                   |                   |            |
| libredwg.cve-2021-39521    | rejected      | src/decode_r2007.c, src/free.c                                                      | absent    |                                                                   |                   |            |
| mruby.cve-2022-0614        | rejected      | src/vm.c                                                                            | absent    |                                                                   |                   |            |
| mruby.cve-2022-1276        | rejected      | mrbgems/mruby-compiler/core/codegen.c                                               | absent    |                                                                   |                   |            |
| njs.cve-2022-32414         | rejected      | src/njs_promise.c                                                                   | absent    |                                                                   |                   |            |
| php.cve-2017-12933         | accepted      | ext/standard/var_unserializer.re                                                    | absent    |                                                                   |                   |            |
