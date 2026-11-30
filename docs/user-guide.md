# Первый проект и восстановление

## Интерфейс 0.7.8

«Обзор» без выбранного проекта показывает общую сводку. Откройте проект из списка
«Состояние проектов», чтобы увидеть только его показатели. Переключатель проекта
в копиях, восстановлении, истории и диагностике сохраняет текущий раздел.

«Проекты» → «Добавить проект» открывает отдельную форму. Укажите серверный путь
либо выберите папку в обозревателе разрешённых корней. «Изменить» находится в строке
проекта. Ошибка пути не стирает имя и описание. Несекретные черновики сохраняются
в текущей вкладке браузера; пароль и подтверждения не сохраняются. При выходе из
изменённой формы браузер предупреждает о несохранённых данных.

«Хранилища» → «Добавить хранилище» → выберите папку, SMB или USB. Для папки сначала
разрешите корень хранения с паролем администратора PTM, затем выберите подпапку и
нажмите «Сохранить и проверить». Это выполняет запись, чтение и удаление пробного
файла. Пароль NAS и пароль администратора PTM — разные поля. Отключение использования
хранилища не равнозначно безопасному отключению физического диска.

Любая кнопка создания бэкапа открывает одну форму: проект → тип → куда сохранять →
«Создать копию». После отправки показано фактическое назначение задания.
Вкладки копий: «Копии», «Создать», «Задания», «Расписания», «Правила хранения».
В таблице — один архив на строку; технические пути, SHA-256 и проверка — в подробностях.
У доступного архива нажмите «Восстановить»: нужная точка уже выбрана.

В восстановлении снимок, связанный с той же копией, не дублирует источник. Страховые
копии вынесены в отдельную группу, по умолчанию источник не выбран. Режим определяет
обязательные поля. Для нового каталога можно выбрать родительскую папку и изменить
предложенный путь; итоговый каталог должен отсутствовать. Предпросмотр описывает
фактические добавления/замены/удаления. Запись начинается только после подтверждения
и слова RESTORE. По завершении заданий экран обновляется автоматически.

«История проекта» объединяет снимки, изменения, сравнение и файлы. «Анализ и
диагностика» объединяет код, аудит, логи и SQLite. Снимок метаданных содержит историю
и хеши, но не гарантирует восстановление содержимого. Перенос приложения находится
в «Настройки → Перенос данных Time Machine» с отдельными вкладками экспорта и импорта.

## Первые шаги

1. Откройте локальный URL, выберите язык и создайте уникальные логин/пароль администратора.
2. Поместите одноразовый проект в разрешённый каталог либо добавьте существующий корень
   через `ptm allow-root`. В Projects добавьте отдельный проект по абсолютному пути.
3. Создайте Metadata snapshot через Analysis. Проверьте исключения; databases/user data
   не исключаются автоматически только из-за расширения.
4. Создайте Full Backup, дождитесь успешной проверки. Настройте secret/encryption policy
   до архивирования реальных секретов; encryption key храните отдельно и сохраняйте вне диска.
5. Измените тестовый файл, создайте Checkpoint либо Incremental и сравните snapshots.
6. В Restore выберите точку и файл/проект/новый каталог, изучите preview. Остановите
   сервисы и запись, явно подтвердите RESTORE. Приложение сначала проверит страховку.
7. Проверьте байты и журнал. При прерывании не удаляйте workspace: запустите новое
   подтверждённое recovery. Автоматический rollback не выполняется.
8. Настройте daily/weekly расписание. Очистка backup по умолчанию выключена.
9. Добавьте Viewer/Operator и выдайте только нужные проекты; restore требует отдельного
   разрешения. Просмотрите сессии/журнал входов. Не используйте реальные проекты для
   первого опыта восстановления.

Metadata Only не означает recoverable. Backup создаёт отдельный Recoverable snapshot
только после проверки сохранённых байтов. Исчезнувший archive остаётся Missing в истории.
Подробности: backups.md, restore.md, analysis-audit.md.
# Version 0.7.7: compact history and confirmed deletion

Dashboard activity, warnings and job lists show at most four entries before internal scrolling. The backup table shows at most five data rows with sticky column headers; search, sorting and pagination remain available. Older records are retained in history.

Administrators can permanently delete a disabled project from Projects. The confirmation page shows its name and source path and requires the exact project name. Cancellation changes nothing. Deletion removes only the project's PTM-managed state, archives and verified owned restore workspaces; the source files and global audit remain. Running operations or unfinished recovery block deletion. Noncanonical legacy storage bindings require a separate reviewed migration and are rejected by automatic deletion.

Administrators can delete an individual backup from its Actions column after confirming its ID. Protected points, incremental parents, active jobs and references from restore history or live previews block deletion. No automatic cascade is performed. Independent metadata snapshots remain; snapshots tied to the removed point become unavailable.

Deletion has a durable journal under the configured state directory's `deletions` folder. A filesystem/database error is reported as failure. Open a new confirmation to retry incomplete cleanup. A project undergoing incomplete cleanup cannot be reattached. Safety checkpoints made before application updates remain independent and are not erased by project deletion.
