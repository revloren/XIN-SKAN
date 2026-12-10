namespace XINSkan.App.Services;

public enum ModuleReadiness
{
    Ready,

    /// <summary>Runs in every check, but part of its stated scope is not delivered yet (named in Purpose).</summary>
    Partial,

    Planned,
}

/// <summary>A row in "what this build can do". Status comes from the code that exists, not from intentions.</summary>
public sealed record ModuleInfo(string Name, string Purpose, ModuleReadiness Readiness, int Stage)
{
    public string StatusText => Readiness switch
    {
        ModuleReadiness.Ready => "Готов",
        ModuleReadiness.Partial => "Частично",
        _ => $"Этап {Stage}",
    };

    public bool IsReady => Readiness == ModuleReadiness.Ready;

    /// <summary>Runs in a check (ready or partly delivered).</summary>
    public bool Runs => Readiness != ModuleReadiness.Planned;
}

/// <summary>
/// Single source of truth for module status shown in the interface. A module moves to Ready only in the commit
/// that connects a working, tested analyzer (see docs/PROGRESS.md).
/// </summary>
public static class ModuleCatalog
{
    public static IReadOnlyList<ModuleInfo> Foundation { get; } =
    [
        new("Ядро и модели", "Конвейер проверки, схема свидетельств, разрешения и согласия", ModuleReadiness.Ready, 1),
        new("Защита только для чтения", "Запрет изменений при компиляции, проверка IL, замер на NTFS", ModuleReadiness.Ready, 2),
        new("Хранилище", "База SQLite на проверку, записи только добавляются", ModuleReadiness.Ready, 3),
    ];

    public static IReadOnlyList<ModuleInfo> Analyzers { get; } =
    [
        new("File Hunter", "Существующие файлы: имена, хеши, подписи, метаданные", ModuleReadiness.Ready, 4),
        new("History Engine", "MFT, USN Journal, Корзина, LNK, Jump Lists, ShellBags, логи Minecraft. Ещё нет: теневые копии (ждут решения владельца)", ModuleReadiness.Partial, 5),
        new("Execution Engine", "Prefetch, BAM/DAM, Amcache, SRUM (трафик программ — с согласием на анализ сети), ShimCache, UserAssist, журналы событий. Ещё нет: проверки Prefetch Windows 11 (версия 31) на настоящих файлах", ModuleReadiness.Partial, 6),
        new("Корреляция", "Связь записей одного файла по номеру MFT и пути, копий — по содержимому (SHA-256, SHA-1 по правилу Amcache); четырнадцать опубликованных правил; High — только при проверенной идентификации и трёх независимых источниках. Ещё нет: связь событий журналов с Prefetch по времени", ModuleReadiness.Partial, 7),
        new("Minecraft Integrity", "Launcher Detector: 16 известных лаунчеров — папки, программы и их версии, записи установщиков, игровые профили, журналы; следы запуска связывает корреляция. Экземпляры, версии и загрузчики, параметры JVM, сверка клиента и библиотек с хешами из файлов версий и клиента — с хешами всех 922 версий Mojang (встроены, без сети). Ещё нет: Modrinth app.db, разбор настроек Lunar/Badlion/Feather (их папки, программа и версия — в Launcher Detector)", ModuleReadiness.Partial, 8),
        new("База клиентов и признаков", "Список заказчика и кандидаты; 9 проектов проверены по исходному коду; 57 хешей выпусков; файлы данных клиентов; каталог 97 функций и совпадение по набору функций; подписанные обновления. Ещё нет: хешей для проектов без файлов на GitHub", ModuleReadiness.Partial, 9),
        new("Network Monitor", "Только с согласия владельца: соединения TCP/UDP по процессам, порты, длительность, интерфейсы и их трафик, признаки для внимания. Ещё нет: трафика по процессам (нужна трассировка), истории SRUM, имён узлов", ModuleReadiness.Partial, 10),
        new("Cloud Trace", "Каждая часть — только с согласия владельца: история загрузок Chrome, Edge, Brave, Opera, Yandex, Vivaldi, Firefox (только загрузки); Telegram Desktop (без tdata); Google Drive для компьютеров; добровольно переданные экспорты (Telegram — только вложения, Google Takeout, папка файлов). Ещё нет: OneDrive, Dropbox, Яндекс Диск, Discord", ModuleReadiness.Partial, 11),
        new("Отчёты", "Для администрации и для эксперта: HTML, PDF (со встроенным системным шрифтом) и JSON, архив материалов — с согласия владельца; в новой папке со своим манифестом, проверка не меняется, прежние отчёты не перезаписываются", ModuleReadiness.Ready, 12),
    ];

    public static bool AnyAnalyzerReady => Analyzers.Any(a => a.IsReady);
}
