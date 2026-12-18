using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Media;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using ExamNet.Shared;

namespace ExamNet.Teacher;

public partial class MainWindow : Window
{
    private readonly TeacherConfig _config;
    private readonly ControlServer _server;
    private readonly ObservableCollection<StudentRecord> _students = new();
    private readonly Dictionary<string, StudentRecord> _byId = new();
    private readonly ICollectionView _view;
    private bool _forceClose;
    private DateTime _lastAlertSound = DateTime.MinValue;

    public MainWindow()
    {
        InitializeComponent();

        _config = TeacherConfig.Load();
        _view = CollectionViewSource.GetDefaultView(_students);
        _view.Filter = FilterPredicate;
        _view.SortDescriptions.Add(new SortDescription(nameof(StudentRecord.HostName), ListSortDirection.Ascending));
        StudentGrid.ItemsSource = _view;

        _server = new ControlServer(_config);
        _server.StudentUpdated += OnStudentUpdated;
        _server.StudentOfflineDuringLock += OnStudentOfflineDuringLock;
        _server.LogMessage += OnLogMessage;

        RefreshHeader();
        StartServerSafe();
    }

    private void StartServerSafe()
    {
        try
        {
            _server.Start();
            var ips = string.Join(", ", ControlServer.GetLocalIpv4Addresses());
            FooterNetworkText.Text = $"本机 IP: {(string.IsNullOrEmpty(ips) ? "未知" : ips)}  |  TCP:{_config.TcpControlPort}";
        }
        catch (Exception ex)
        {
            MessageBox.Show(this,
                $"启动监听端口 {_config.TcpControlPort} 失败：{ex.Message}\n请在“系统设置”中更换端口，或检查是否被其他程序占用。",
                "启动失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnStudentUpdated(StudentSnapshot snap)
    {
        Dispatcher.BeginInvoke(() =>
        {
            if (!_byId.TryGetValue(snap.StudentId, out var rec))
            {
                rec = new StudentRecord { StudentId = snap.StudentId };
                _byId[snap.StudentId] = rec;
                _students.Add(rec);
            }

            rec.HostName = snap.HostName;
            rec.IpAddress = snap.IpAddress;
            rec.IsOnline = snap.IsOnline;
            rec.IsLocked = snap.IsLocked;
            rec.Mode = snap.Mode;
            rec.LastSeen = snap.LastSeen;
            rec.ActiveWhitelistCount = snap.ActiveWhitelistCount;
            rec.FilterEngine = snap.FilterEngine;
            rec.LastError = snap.LastError;

            _view.Refresh();
            RefreshStats();
        });
    }

    private void OnStudentOfflineDuringLock(string hostName, string ip)
    {
        Dispatcher.BeginInvoke(() =>
        {
            if ((DateTime.UtcNow - _lastAlertSound).TotalSeconds >= 3)
            {
                _lastAlertSound = DateTime.UtcNow;
                SystemSounds.Exclamation.Play();
            }
            RefreshStats();
        });
    }

    private void OnLogMessage(string msg)
    {
        Dispatcher.BeginInvoke(() => FooterLogText.Text = msg);
    }

    private void RefreshHeader()
    {
        RoomBadgeText.Text = $"教室：{_config.RoomId}";
        if (_server.ClassLocked)
        {
            ClassStatusBadge.Background = new SolidColorBrush(Color.FromRgb(220, 38, 38));
            ClassStatusText.Text = "当前：考试锁定中";
        }
        else
        {
            ClassStatusBadge.Background = new SolidColorBrush(Color.FromRgb(22, 163, 74));
            ClassStatusText.Text = "当前：正常上网";
        }
        RefreshStats();
    }

    private void RefreshStats()
    {
        int online = _students.Count(s => s.IsOnline);
        int locked = _students.Count(s => s.IsOnline && s.IsLocked);
        int offline = _students.Count(s => !s.IsOnline);
        StatsText.Text = $"在线 {online}  |  已锁 {locked}  |  离线 {offline}";

        if (_server.ClassLocked && offline > 0)
        {
            var names = string.Join("、", _students.Where(s => !s.IsOnline).Take(5).Select(s => s.HostName));
            if (offline > 5) names += " 等";
            OfflineAlertText.Text = $"注意：考试锁定期间有 {offline} 台学生机离线（{names}），请核查是否断网或拔线！";
            OfflineAlertBanner.Visibility = Visibility.Visible;
        }
        else
        {
            OfflineAlertBanner.Visibility = Visibility.Collapsed;
        }
    }

    private bool FilterPredicate(object obj)
    {
        if (obj is not StudentRecord rec) return false;

        var keyword = SearchBox?.Text?.Trim();
        if (!string.IsNullOrEmpty(keyword))
        {
            bool match = rec.HostName.Contains(keyword, StringComparison.OrdinalIgnoreCase)
                         || rec.IpAddress.Contains(keyword, StringComparison.OrdinalIgnoreCase);
            if (!match) return false;
        }

        return (FilterCombo?.SelectedIndex ?? 0) switch
        {
            1 => rec.IsOnline,
            2 => !rec.IsOnline,
            3 => rec.IsOnline && rec.IsLocked,
            _ => true
        };
    }

    private void Filter_Changed(object sender, EventArgs e) => _view?.Refresh();

    private void BtnShowOfflineOnly_Click(object sender, RoutedEventArgs e)
    {
        FilterCombo.SelectedIndex = 2;
    }

    private async void BtnLockAll_Click(object sender, RoutedEventArgs e)
    {
        await _server.SetClassLockedAsync(true);
        RefreshHeader();
    }

    private async void BtnUnlockAll_Click(object sender, RoutedEventArgs e)
    {
        await _server.SetClassLockedAsync(false);
        RefreshHeader();
    }

    private async void BtnRowLock_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string id })
            await _server.SetStudentModeAsync(id, ControlMode.ForceLock);
    }

    private async void BtnRowUnlock_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string id })
            await _server.SetStudentModeAsync(id, ControlMode.ForceUnlock);
    }

    private async void BtnRowFollow_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string id })
            await _server.SetStudentModeAsync(id, ControlMode.FollowClass);
    }

    private async void BtnWhitelist_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new WhitelistDialog(_config.WhitelistLines) { Owner = this };
        if (dlg.ShowDialog() == true)
        {
            await _server.UpdateWhitelistAsync(dlg.ResultLines);
        }
    }

    private async void BtnSettings_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new SettingsDialog(_config) { Owner = this };
        if (dlg.ShowDialog() == true)
        {
            _config.Save();
            RefreshHeader();
            if (dlg.NetworkSettingsChanged)
            {
                _students.Clear();
                _byId.Clear();
                StartServerSafe();
                RefreshStats();
            }
            else
            {
                await _server.PushSettingsAsync();
            }
        }
    }

    private void BtnClearOffline_Click(object sender, RoutedEventArgs e)
    {
        var offlineIds = _students.Where(s => !s.IsOnline).Select(s => s.StudentId).ToList();
        foreach (var id in offlineIds)
        {
            _server.RemoveStudent(id);
            if (_byId.Remove(id, out var rec))
                _students.Remove(rec);
        }
        RefreshStats();
    }

    private async void Window_Closing(object? sender, CancelEventArgs e)
    {
        if (_forceClose)
            return;

        if (_server.ClassLocked)
        {
            var res = MessageBox.Show(this,
                "当前处于【考试锁定中】。\n关闭教师端前，是否先解除全班锁定？\n\n选择“是”：立即解锁并退出。\n选择“否”：直接退出（学生机将在失联超时后自动解锁）。\n选择“取消”：留在本界面。",
                "退出确认", MessageBoxButton.YesNoCancel, MessageBoxImage.Question);

            if (res == MessageBoxResult.Cancel)
            {
                e.Cancel = true;
                return;
            }
            if (res == MessageBoxResult.Yes)
            {
                e.Cancel = true;
                _forceClose = true;
                IsEnabled = false;
                try
                {
                    await _server.SetClassLockedAsync(false);
                    await Task.Delay(400);
                }
                finally
                {
                    _server.Dispose();
                    Close();
                }
                return;
            }
        }
        _server.Dispose();
    }
}
