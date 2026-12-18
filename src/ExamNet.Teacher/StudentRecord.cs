using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Media;
using ExamNet.Shared;

namespace ExamNet.Teacher;

public sealed class StudentRecord : INotifyPropertyChanged
{
    private static readonly Brush OfflineBrush = CreateFrozenBrush(185, 28, 28); // red-700
    private static readonly Brush LockedBrush = CreateFrozenBrush(217, 119, 6);  // amber-600
    private static readonly Brush OnlineBrush = CreateFrozenBrush(21, 128, 61);  // green-700

    private static Brush CreateFrozenBrush(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }

    private string _hostName = string.Empty;
    private string _ipAddress = string.Empty;
    private bool _isOnline;
    private bool _isLocked;
    private ControlMode _mode = ControlMode.FollowClass;
    private DateTime _lastSeen = DateTime.Now;
    private int _activeWhitelistCount;
    private string _filterEngine = "待机";
    private string? _lastError;

    public string StudentId { get; init; } = string.Empty;

    public string HostName
    {
        get => _hostName;
        set => SetField(ref _hostName, value);
    }

    public string IpAddress
    {
        get => _ipAddress;
        set => SetField(ref _ipAddress, value);
    }

    public bool IsOnline
    {
        get => _isOnline;
        set
        {
            if (SetField(ref _isOnline, value))
            {
                OnPropertyChanged(nameof(StatusText));
                OnPropertyChanged(nameof(StatusBrush));
            }
        }
    }

    public bool IsLocked
    {
        get => _isLocked;
        set
        {
            if (SetField(ref _isLocked, value))
            {
                OnPropertyChanged(nameof(StatusText));
                OnPropertyChanged(nameof(StatusBrush));
            }
        }
    }

    public ControlMode Mode
    {
        get => _mode;
        set
        {
            if (SetField(ref _mode, value))
                OnPropertyChanged(nameof(ModeText));
        }
    }

    public DateTime LastSeen
    {
        get => _lastSeen;
        set
        {
            if (SetField(ref _lastSeen, value))
                OnPropertyChanged(nameof(LastSeenText));
        }
    }

    public int ActiveWhitelistCount
    {
        get => _activeWhitelistCount;
        set => SetField(ref _activeWhitelistCount, value);
    }

    public string FilterEngine
    {
        get => _filterEngine;
        set => SetField(ref _filterEngine, value);
    }

    public string? LastError
    {
        get => _lastError;
        set
        {
            if (SetField(ref _lastError, value))
                OnPropertyChanged(nameof(StatusText));
        }
    }

    public string StatusText
    {
        get
        {
            if (!IsOnline) return "离线";
            var baseText = IsLocked ? "已锁定" : "正常上网";
            return string.IsNullOrWhiteSpace(LastError) ? baseText : $"{baseText} (异常)";
        }
    }

    public Brush StatusBrush
    {
        get
        {
            if (!IsOnline) return OfflineBrush;
            if (IsLocked) return LockedBrush;
            return OnlineBrush;
        }
    }

    public string ModeText => Mode switch
    {
        ControlMode.ForceLock => "单独锁定",
        ControlMode.ForceUnlock => "单独放行",
        _ => "跟随全班"
    };

    public string LastSeenText => LastSeen.ToString("HH:mm:ss");

    public event PropertyChangedEventHandler? PropertyChanged;

    private bool SetField<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
            return false;
        field = value;
        OnPropertyChanged(name);
        return true;
    }

    private void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
