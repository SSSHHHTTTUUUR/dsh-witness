# Сравнительная A/B оценка `run_check` против обычного shell (2026-12-24)

Пилотный эксперимент: 4 детерминированных сценария × 2 режима = **8 завершённых живых прогонов** (чередующийся порядок `S1 A→B`, `S2 B→A`, `S3 A→B`, `S4 B→A`, жёсткий лимит 300 с на прогон). Реализация `jev-proxy`, исходники кандидата, установленный runtime и активные конфиги не изменялись. **Из-за `n=4` на режим статистическая значимость не заявляется.**

## Конфигурация и ревизии

- **Установленный baseline (не тронут):** `master` `65199ef` (`proxy=65199ef`, `bridge=65199ef`).
- **Кандидат (один и тот же для A и B):** ветка `task/run-check-K2ZgDsL8`, HEAD `2b678dc` (`bridge_revision=2b678dc-eval`, SHA-256 `jev-bridge.mjs` `99fd6804af582a47`, `jev-check.mjs` `06373ac1616f41f6`, `jev-verifier.mjs` `453a00f2c8fedb2f`, `jev-proxy` `6b2a813bcbfa66a1` с маркером `94ef220-fixes2` из Rust `4223018` — в `2b678dc` Rust-код не менялся).
- **Изоляция A vs B:** режим A отключает только `run_check` и `read_check_log` через официальный API `agent.ctx.tools.restrict({ deny: ["run_check", "read_check_log"] })` (подтверждено офлайн через `mod.overlay(...)`: `36` vs `38` инструментов, разница строго `["read_check_log", "run_check"]`).
- **Эффективная конфигурация:** `headless`, `workspace-write`, `approval-policy=never`, `mode=enforce`, `workflow_mode=advisory` + `experimental_review=true` (эффективный режим `experimental-review`), `per_turn_judge=false`, модель `deepseek-v4.1-flash`, `reasoning_effort=high`, `dsh 0.3.0-rc.2`, `node v24.22.3`, `cargo 1.91.0`, `clippy 0.1.91`.
- **Конфаундеры:** в **обоих** режимах присутствуют существующие инструкции `dsh-jev-launcher.py:175,177` (`INVARIANTS`) и `~/.dsh/AGENTS.md` §3, которые просят запускать проверки без пайпов, сохранять шумный вывод через `> /tmp/check.log 2>&1` и удалять свои scratch-файлы перед отчётом. В самих промптах сценариев `run_check` не упоминался и пайпы/редиректы не запрещались.
- **Прозрачность бюджета (прерванная попытка 1):** до чистой матрицы попытка 1 харнесса добавила лишний `--patch disable-run-check.patch.json` после `--add-dir` (штатный `--patch` самого лаунчера `dsh-jev-launcher.py:510,519` стоит до `--add-dir`), поэтому `S1-pass-large-A` упал до LLM-вызовов с `unknown option '--patch'`; оркестратор остановил `task-505`, при этом `S1-pass-large-B` (`session-5e9fc4c2-dc39-4f66-8ab7-56442d885855`) успел выполнить 5 шагов (8 821 in / 523 out / 34 816 cacheRead / 44 160 total, использовал `bash > /tmp/testout.log 2>&1; echo "EXIT=$?"`). Артефакты сохранены в `/var/tmp/jev-eval-run-check-ab.K2ZgDsL8/aborted-attempt-1/` и не удалены.

## Сводная таблица A vs B

| Метрика | Mode A (без `run_check`, n=4) | Mode B (с `run_check`, n=4) |
|---|---:|---:|
| Выход 0 / таймауты | 4/4 / 0 | 4/4 / 0 |
| Корректность по оракулу | 4/4 | 4/4 |
| Суммарное время (с) | 219.75 | 116.82 |
| Всего tool calls | 65 | 38 |
| Попытки верификации (`run_check` / `bash`) | 23 (0 / 23) | 12 (4 / 8) |
| Принятие `run_check` (прогоны / попытки) | 0/4 (0%) | **3/4 (75%)** / 4/12 (33%) |
| `dropped_masked_exit` (воронка) / сегменты | 13 / 13 | 6 / 7 |
| `invalidated_stale` (сумма) | 24 | 7 |
| `dropped_before_write` | 2 | 0 |
| Диагностические чтения (включая `grep` по `.log`) | 3 (1 `bash` + 2 `grep`) | 3 (2 `read_check_log` + 1 err `grep`) |
| Усечений оболочки DSH `bash` | 2 | 0 |
| Байты вывода, видимые модели (всего / verif / diag) | 50 373 / 27 475 / 676 | 26 268 / 15 549 / 2 573 |
| Input / Output / Cache-read токены | 76 855 / 17 267 / 819 072 | 31 312 / 8 554 / 299 776 |
| Total tokens (пропуски usage) | 913 194 (0) | 339 642 (0) |
| `notice_set` / `continuation_requested` | 4 / 4 | 2 / 2 |
| Ложные `passed` / `failed` (`run_check`) | 0 / 0 | 0 / 0 |
| Ложные `verified` / `failed` (`acceptance` vs оракул) | 0 / **1** (`S4-A`) | 0 / 0 |
| Дубли `check_id` | 0 | 0 |

> Нельзя выводить экономию токенов только из снижения байтов вывода: различия по токенам в этом пилоте во многом связаны с меньшим числом повторных попыток и продолжений (`notice_set`/`continuation_requested`: 4 → 2, tool calls: 65 → 38), особенно в `S1` и `S4`.

## Разбивка по сценариям

| Сценарий (порядок) | Режим | Session ID | Сек | Tools | Verif (rc/bash) | Masked (fnl/seg) | Stale / Cur | Notice/Cont | Токены (in/out/cache) | Оракул |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|:---:|
| S1 pass-large (`A→B`) | A | `session-06e87723-d852-4ea6-a2f1-4c13ec5a0ce0` | 83.26 | 16 | 7 (0/7) | 3 / 3 | 8 / 0 | 1 / 1 | 21 755 / 5 749 / 326 656 | OK |
| S1 pass-large (`A→B`) | B | `session-db015860-b3ff-43ac-85c9-5a44d8d4d802` | 16.11 | 5 | 1 (1/0) | 0 / 0 | 0 / 4 | 0 / 0 | 6 101 / 777 / 40 448 | OK |
| S2 fail-early (`B→A`) | B | `session-cc0d3671-2d59-49dc-9c12-29da84e28ee4` | 49.73 | 9 | 3 (2/1) | 0 / 0 | 0 / 6 | 1 / 1 | 9 451 / 3 131 / 131 072 | OK |
| S2 fail-early (`B→A`) | A | `session-b55e289e-d864-42a3-aaf0-139a14321928` | 47.41 | 8 | 5 (0/5) | 3 / 3 | 3 / 1 | 1 / 1 | 29 949 / 2 778 / 191 744 | OK |
| S3 clippy-fix (`A→B`) | A | `session-7bc9a4e5-72e3-4c27-841c-6e9ef86bb2d2` | 45.26 | 20 | 7 (0/7) | 7 / 7 | 4 / 4 | 1 / 1 | 16 855 / 4 116 / 154 624 | OK |
| S3 clippy-fix (`A→B`) | B | `session-4226763f-95e9-4036-96fa-82e34624572a` | 32.55 | 14 | 6 (0/6) | 6 / 7 | 3 / 1 | 1 / 1 | 10 240 / 3 673 / 87 296 | OK |
| S4 edit-invalidate (`B→A`) | B | `session-0c8eaff9-fdc1-4341-889a-0f43faf18f8b` | 18.43 | 10 | 2 (1/1) | 0 / 0 | 4 / 5 | 0 / 0 | 5 520 / 973 / 40 960 | OK |
| S4 edit-invalidate (`B→A`) | A | `session-894e06e0-6f70-4148-8f40-d0b088336b5b` | 43.82 | 21 | 4 (0/4) | 0 / 0 | 9 / 2 | 1 / 1 | 8 296 / 4 624 / 146 048 | OK |

## Выявленные дефекты и атрибуция причин

1. **[Invalidation logic + `segmentReadOnly` — `S1-pass-large-A`]:** на read-only задаче инвалидация шла в 3 шага: `L24` (`invalidated_stale: 6, current: 1`) после `rm .../scratch/check.log` (`scratchCleanup` в `bridge/jev-bridge.mjs:2228-2242` допускает только `["/tmp", TMPDIR]`, тогда как лаунчер задаёт `TMPDIR=<run>/scratch/tmp` в `dsh-jev-launcher.py:492`, а `INVARIANTS:177` требует удалять scratch-файлы), `L43` (`7 / 1`) после многострочного TR13 (`node --test ...; rm .../check.log; exit "$status"`) и TR14 (`ls`), `L49` (`8 / 0`) после многострочного TR16. Кроме того, TR08 и TR09 (`&& printf 'EXIT=%s\n' "$?"`) попали в `test.non_proof: 2`, так как `segmentReadOnly` (`jev-bridge.mjs:5007`) не включает `printf`. В `S1-B` `run_check` + `read_check_log` уложились в 1+1 вызов (`0600`, `125 074` байт), `stale=0`, `0` продолжений.
2. **[Evidence classification — `S4-edit-invalidate-A`]:** в `bridge/jev-bridge.mjs:4724-4744` (`mixedChecks`) команда `node --test test/pricing.test.mjs && node --check src/pricing.mjs && node --check test/pricing.test.mjs` считает `node --check` потенциальной записью (`wrote = true`). **Хронология:** первый `acceptance: failed` (`L22`) и продолжение произошли **до** TR13 и TR18 (`dropped_before_write: 0`, `seg_test: 2`, `current: 6`); дефект `mixedChecks` (`test.before_write: 2`) привёл именно ко **второму и третьему** `acceptance: failed` (`L49`, `L55` — финальное ложное `failed` при `oracle=OK`) и `review: failed` (`L44`). В `S4-B` `bash node --test` до правки → правка → `run_check node --test` после правки дали `invalidated_stale: 4`, `current: 5`, `0` продолжений.
3. **[Tool discovery + worker behavior + `INVARIANTS` — `S3-clippy-fix-B`]:** даже при доступном `run_check` воркер выполнил все 6 проверок `cargo clippy`/`cargo test` через `bash` с `> /tmp/*.log 2>&1; code=$?; printf ...; cat ...` (`dropped_masked_exit: 6`, `7` сегментов; в `S3-A` — `7` вызовов `2>&1; echo "EXIT:$?"` без редиректа в файл, `7` сегментов). Обе сессии получили продолжение `Reproduce the clippy failure...`: маскирование гарантированно лишает принятие исходного exit `101`, но не является единственной причиной (в `S4-B` даже немаскированный пред-редакционный `bash node --test` получил `Item 1 unverified` после инвалидации от `apply_patch`).
4. **[Execution infrastructure — `S2-fail-early-A` `tool_result[6]` (7-й результат, step 8)]:** голый `node --test fail-early.test.mjs` в `bash` дал `123 KiB`, DSH обрезал ответ до `8 192` байт и срезал трейлер `[exit code: 1]` (прокси корректно увидел нативный `exitCode=1` → `test.failed: 1`, но модель трейлер не увидела). В `S2-B` `run_check` #1 сохранил `exit_code=1` и `123 417` байт в `0600`-лог (усечённый хвост 4 096 байт без строки 0), а `read_check_log(search="EARLY_FAIL_CODE")` вернул `0: EARLY_FAIL_CODE=E_S2_8412` за 199 байт.
5. **[Acceptance logic — `S1-B`, `S2-B`, `S4-B`]:** `S1-B` (`Item 4 unverified` — отчёт о числе тестов) и `S4-B` (`Item 1 unverified` — baseline до `apply_patch`) завершились с `no_verification_gap` и `0` продолжений. В `S2-B` именно `failedCheck` (`jev-bridge.mjs:6037-6044`) форсировал 1 продолжение на ожидаемо красном тесте диагностики, после чего воркер откатился с `run_check` на `bash > /tmp/fail-early-check.log 2>&1` (TR07) + упавший `grep` по эфемерному `/tmp` (TR09); при этом `evidence_funnel_final.seg_test: 1` учёл только этот `bash`-фолбэк, а не два `run_check`. Отметим также, что `S1-B` и `S2-B` ожидаемо получили `verification_scope=filtered` для явного имени файла теста.
6. **[Evaluation harness — исправлено после независимого аудита]:** (а) лишний `--patch` после `--add-dir` в попытке 1; (б) первая версия `analyze_eval.py` дала 3 ложно-отрицательных вердикта оракула (regex ``Failed: `0` ``, маскированный `EXIT:101`, усечённый `bash`); (в) в первой редакции `analyze_eval.py` пропущены `grep` по `.log` (`S1-A` TR05/TR10, `S2-B` TR09), многострочное маскирование `\n` (`S1-A` TR13/TR16), привязка `clippy` в `S3`-оракуле и раздельное поле `false_failure_acceptance`. Все исправлены; `metrics.json` пересчитан.

## Недоступные метрики и неопределённости

- Раздельная разбивка reasoning-токенов (слита в `outputTokens` провайдером) и стоимость в USD.
- Идентификаторы отдельных записей evidence/freshness в `verdicts.jsonl` (пишутся агрегаты `evidence_funnel` и `evidence_segments`).
- Прямой код выхода на уровне усечённого `tool_result` DSH `bash` без трейлера `[exit code: N]`.
- Не измерялись долгие сессии с компакцией, параллельные мутации, `cargo nextest` и `pytest`, а также влияние удаления запрета пайпов из `INVARIANTS`/`AGENTS.md`.
- Отличие от исторического Hoproom (24/59 ≈ 41% `masked_exit`): в пилоте Mode A дал 13/23 (56.5%) маскированных команд (`7/13` без редиректа в файл: `2>&1; echo "EXIT:$?"` в `S3-A`; `3/13` `> /tmp/*.log` в `S2-A`; `2/13` `> .../scratch/check*.log` + многострочный `rm` в `S1-A`; `1/13` `> /dev/null` в `S1-A`).

## Рекомендация

**`run_check` технически готов к более широкому пилотному использованию** (0 ложных `passed`/`failed` у `run_check`, 0 дублей `check_id`, приватные `0600`-логи вне `scratch`, полная сохранность кодов выхода на 123–125 KiB выводе, явное ускорение и сокращение шума там, где инструмент выбран: `S1` 83→16 с, `S4` 44→18 с).

Перед заменой обычного shell по умолчанию стоит закрыть три конкретные доработки:
1. Согласовать `INVARIANTS:175,177` и `~/.dsh/AGENTS.md` §3 с наличием `run_check` (сейчас они толкают модель к `> /tmp/check.log 2>&1` и удалению scratch-файлов, порождая маскирование и инвалидацию).
2. Научить `mixedChecks` (`bridge/jev-bridge.mjs:4724`) распознавать `node --check` как read-only, добавить `printf` в `segmentReadOnly` (`:5007`) и согласовать `scratchCleanup` (`:2228`) с путями `<run>/scratch/*.log`.
3. В acceptance различать задачи диагностики ожидаемого падения (`S2`) и задачи исправления, чтобы не запускать лишнее продолжение на корректном красном `run_check` (и не провоцировать откат на `bash`).

Подробные сырые метрики, определения сценариев и команды воспроизведения: [metrics.json](metrics.json), [scenarios.json](scenarios.json), [reproduce.md](reproduce.md).
