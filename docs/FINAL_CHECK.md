# Финальная проверка

Этап «Финальное тестирование» (ТЗ, разделы 23, 24, 26). Для каждого пункта — чем он подтверждён и что остаётся открытым. Тесты названы так, как они называются в коде; CI — `.github/workflows/ci.yml`.

## Сборка и окружение

- Сборка: `dotnet build XINSkan.slnx -c Release`, предупреждения — ошибки; анализаторы: правила .NET (Recommended), xUnit, запрет API (`BannedSymbols.txt`), проверки платформы CA1416.
- CI на двух выпусках Windows (матрица): **windows-2022** (сборка 20348 — кодовая база Windows 10 21H2) и **windows-2025** (сборка 26100 — Windows 11 24H2). На обоих — сборка, все тесты, живые проверки тома NTFS, журнала USN, реестра, Prefetch, сетевых таблиц и реальных JAR-файлов клиентов. Это серверные выпуски: на настольных Windows 10 и 11 приложение мной не запускалось (см. «Что остаётся»).
- Вне CI (Linux, без NuGet) — та же логика собирается и проверяется офлайн-набором: 508 тестов, 34 пропущены (им нужны образцы или Windows).

## ТЗ 23 — что проверено

| Пункт | Чем подтверждено |
| --- | --- |
| Поиск существующих файлов | File Hunter: `Programs_in_the_profile_and_temp_are_recorded_as_existed_with_sha`, `Renamed_archive_is_recognised_by_content`, проверка целиком `Records_found_by_file_hunter_are_stored_and_the_folder_verifies` |
| Удалённые файловые артефакты | `Deleted_and_timestomped_files_are_found_on_a_windows_volume_and_nothing_changes` (настоящий том, CI), корзина, `Ran_then_deleted_is_low_and_needs_the_deletion_after_the_run` |
| MFT и USN Journal | `Create_rename_timestomp_and_delete_are_read_from_the_real_journal_without_changing_it` (CI), эталонные образцы MFT, `Timestomp_needs_both_mft_and_usn_and_is_medium` |
| Prefetch | `Prefetch_may_record_execution`, версии формата и сжатие (образцы в CI), `Disabled_prefetch_is_a_low_sign_with_its_innocent_explanations` |
| Свидетельства запуска | Prefetch, Amcache, BAM/DAM, SRUM (свой читатель ESE, сверен с тестами plaso на реальной базе), ShimCache (сверен с тестами plaso: значения Windows 8.0–10 и настоящий куст Windows 7), UserAssist, журналы событий, Jump Lists, LNK — `docs/EXECUTION_ENGINE.md`; живой запуск программы из временной папки (CI) |
| Лаунчеры (ТЗ 14) | отдельный модуль `launchers` — `docs/LAUNCHER_DETECTOR.md`: `A_launcher_is_described_by_its_folders_program_installer_entry_profiles_and_logs`, `Client_launchers_unofficial_launchers_and_machine_installs_are_found_without_reading_their_settings`; следы запуска — правило `LAUNCHER_RAN` |
| Minecraft-каталоги | `Minecraft_root_is_recognised_by_name_or_by_markers`, `Official_launcher_profiles_versions_and_libraries_are_checked`, `Clients_of_official_versions_are_compared_with_what_Mojang_publishes` |
| Известные названия | `Specific_names_match_in_any_place`, `Ordinary_words_and_unrelated_files_do_not_match_outside_minecraft`, `A_name_match_never_reaches_identification` |
| Копии по содержимому | `Use_of_a_copy_with_the_same_content_counts_for_the_identified_file`, `A_file_with_the_amcache_sha1_of_a_program_run_under_another_name_is_a_renamed_copy`, `Programs_carry_the_sha1_amcache_would_record_for_them` |
| Переименованные файлы | `Renamed_archive_is_recognised_by_content`, `A_rename_that_hides_a_jar_is_low_with_the_old_and_new_names`, `Hidden_by_rename_and_defender_flagged_are_medium_with_two_families` |
| SHA-256 | `A_real_release_hash_in_the_built_in_database_is_an_exact_match_whatever_the_file_is_called`; хеши только реальных файлов из указанных источников (CI-задача «Release hashes of verified projects») |
| Функциональные сигнатуры | `Strong_features_from_several_categories_in_one_jar_are_a_multiple_feature_match`, `Fewer_strong_features_are_only_possible`, `Release_jars_of_cheat_clients_are_identified_and_legitimate_mods_are_not` (настоящие JAR, CI) |
| Добровольные экспорты (ТЗ 13) | `Telegram_attachments_are_read_with_their_files_and_never_the_messages`, `The_database_recognises_a_client_received_in_a_chat`, `Without_the_owners_consent_nothing_is_read_and_a_missing_folder_is_stated`, `A_damaged_telegram_export_is_stated_and_its_files_are_still_read` |
| Сетевой мониторинг | `Connections_are_tied_to_processes_and_interfaces_counted`, `Without_the_owners_consent_nothing_is_read`, настоящие таблицы TCP/UDP (CI) |
| Сопоставление PID | соединение → процесс по PID с путём и временем запуска (время запуска отличает повторно выданный PID): `Connections_are_tied_to_processes_and_interfaces_counted`; на живой системе — собственный процесс теста и владелец слушающего порта (CI) |
| Временная шкала | корреляция по времени и семействам источников (`docs/CORRELATION.md`), `The_timeline_is_the_records_behind_findings_in_time_order`, раздел «Хронология» отчётов |
| Формирование отчётов | `docs/REPORTS.md`: HTML, PDF, JSON, архив; проверка целиком → отчёты (CI) |
| Отмена проверки | `Cancellation_keeps_collected_records_and_marks_remaining_modules`, `Cancellation_stops_promptly_and_keeps_what_was_recorded` |
| Повторная проверка | `A_second_investigation_leaves_the_first_untouched` |
| Защита старых отчётов | `Each_run_writes_a_new_closed_folder_and_never_overwrites_an_earlier_one`; файлы отчёта только для чтения, свой манифест |
| Read-Only ограничения | запрет API при компиляции; `Read_only_assemblies_contain_no_banned_calls` (проверка IL); `Platform_imports_only_reading_and_querying_functions`; замер тома до и после проверки на NTFS (CI) — `docs/SECURITY.md` |

Тестовые данные контролируемые: образцы создаются скриптами (`tools/fixtures`), берутся из открытых корпусов с указанной фиксацией или создаются на одноразовой машине CI. Чужие компьютеры не использовались.

## ТЗ 24 — производительность

| Требование | Как выполнено |
| --- | --- |
| Не зависать, асинхронная архитектура | конвейер `InvestigationRunner` асинхронный; интерфейс запускает проверку и отчёты вне потока интерфейса |
| Прогресс | каждый модуль сообщает «выполняется» и итог — `Progress_is_reported_for_every_module_and_a_failing_module_does_not_lose_the_others` (новый тест); строка прогресса в интерфейсе |
| Ограничение ресурсов | пределы на число файлов, размер хешируемого файла, число соединений и записей, размер разбираемых баз — каждый с записью ограничения (`Files_above_the_hash_limit_are_recorded_without_hash`, `Too_many_connections_are_capped_and_said_so`) |
| Большие каталоги | обход без рекурсии стеком, потоковая запись в SQLite; корреляция 200 000 записей — `Two_hundred_thousand_records_are_correlated_quickly`; отчёты пишутся потоком |
| Ошибка модуля не теряет результаты | сбой изолируется, остальные модули продолжают — тот же новый тест; ошибки сохраняются |
| Отмена | см. выше; отмена не прерывает сохранение |
| Промежуточные результаты | записи сохраняются по мере сбора, контрольные точки после модулей (`Checkpoints`), незакрытая папка отмечается |

## ТЗ 26 — критерии готовности

| № | Критерий | Состояние |
| --- | --- | --- |
| 1 | Собирается без ошибок | да: CI, предупреждения — ошибки |
| 2 | Windows 10 и Windows 11 | CI на кодовых базах обоих (Server 2022 и 2025); на настольных выпусках не запускалось — нужен ручной прогон |
| 3 | Основные экраны работают | экраны показывают только реальные данные — `tests/XINSkan.AppTests` проверяют данные за каждым экраном; внешний вид и работа окна на настольной Windows мной не проверены |
| 4 | Реальные анализаторы подключены | все модули этапов 4–11 запускаются в проверке; без нужных прав — пропуск с причиной |
| 5 | Нет фиктивных результатов | демонстрационных данных нет; неготовое помечено «частично» с перечнем недостающего (`ModuleCatalog`) |
| 6 | База сигнатур расширяется | подписанные обновления (`Signed_updates_are_used_only_when_trusted_intact_and_newer`), журнал изменений; см. «Что остаётся» про ключ |
| 7 | Network Monitor работает | да, с согласия владельца; настоящие таблицы в CI |
| 8 | Корреляция событий | да, `docs/CORRELATION.md` |
| 9 | Два типа отчётов | да, для администрации и для эксперта |
| 10 | Отмена сохраняет результаты | да, тесты отмены |
| 11 | Отчёты не перезаписываются | да |
| 12 | У источников описаны ограничения | неполный сбор без ограничения не принимается схемой (`Incomplete_collection_must_state_limitations`); ограничения в отчётах и документации каждого модуля |
| 13 | Read-Only протестированы | да, три уровня |
| 14 | Ошибки показываются пользователю | после проверки — карточка «Пропуски и ошибки модулей»: каждый пропущенный и сбойный модуль с причиной и сообщения ошибок (первые пять на модуль, остальные — в отчёте для эксперта) — `Skipped_and_failed_modules_and_their_errors_are_shown_to_the_user` (новый тест); все ошибки — в отчётах |
| 15 | Неизвестное не объявляется читом | имя не даёт опознания (`A_name_match_never_reaches_identification`), обычные слова — не совпадение, легальные моды не опознаются (`Release_jars_of_cheat_clients_are_identified_and_legitimate_mods_are_not`), High — только опознание по хешу или проверенному компоненту плюс два других источника; XIN SKAN не выносит вердикт |

## Что остаётся

- **Ключ подписи обновлений базы.** Список доверенных ключей пуст: закрытый ключ должен создать и хранить только владелец проекта (`xinskan-db keygen`), а открытый — добавить в `TrustedKeys`. До этого используется встроенная база; подписанные обновления отклоняются как недоверенные.
- **Настольные Windows 10 и 11.** Нужен ручной прогон приложения на обеих системах: запуск, проверка с правами администратора и без, отчёты, отмена.
- Частичные модули и их недостающее перечислены в `README.md` и документах этапов (теневые копии, SRUM, OneDrive/Dropbox и др.).
