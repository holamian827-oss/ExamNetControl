using System.Security.Cryptography;
using System.Windows;
using Microsoft.Win32;

namespace ExamNet.Teacher;

public partial class SettingsDialog : Window
{
    private readonly TeacherConfig _config;
    public bool NetworkSettingsChanged { get; private set; }

    public SettingsDialog(TeacherConfig config)
    {
        InitializeComponent();
        _config = config;

        TxtRoomId.Text = config.RoomId;
        TxtSecret.Text = config.SharedSecret;
        TxtUdpPort.Text = config.UdpDiscoveryPort.ToString();
        TxtTcpPort.Text = config.TcpControlPort.ToString();
        TxtFailOpen.Text = config.FailOpenTimeoutSeconds.ToString();
        TxtDnsRefresh.Text = config.DnsRefreshIntervalSeconds.ToString();
    }

    private void BtnGenSecret_Click(object sender, RoutedEventArgs e)
    {
        TxtSecret.Text = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
    }

    private bool ApplyFields(out string error)
    {
        error = string.Empty;
        var room = TxtRoomId.Text.Trim();
        var secret = TxtSecret.Text.Trim();
        if (string.IsNullOrEmpty(room) || string.IsNullOrEmpty(secret))
        {
            error = "教室编号和通信密钥不能为空。";
            return false;
        }
        if (!int.TryParse(TxtUdpPort.Text, out int udp) || udp is <= 0 or > 65535 ||
            !int.TryParse(TxtTcpPort.Text, out int tcp) || tcp is <= 0 or > 65535)
        {
            error = "端口号必须为 1~65535 之间的整数。";
            return false;
        }
        if (!int.TryParse(TxtFailOpen.Text, out int failOpen) || failOpen is < 15 or > 3600)
        {
            error = "失联自动解锁时间必须为 15~3600 秒。";
            return false;
        }
        if (!int.TryParse(TxtDnsRefresh.Text, out int dnsRefresh) || dnsRefresh is < 15 or > 600)
        {
            error = "DNS 刷新间隔必须为 15~600 秒。";
            return false;
        }

        if (_config.RoomId != room || _config.SharedSecret != secret ||
            _config.UdpDiscoveryPort != udp || _config.TcpControlPort != tcp)
        {
            NetworkSettingsChanged = true;
        }

        _config.RoomId = room;
        _config.SharedSecret = secret;
        _config.UdpDiscoveryPort = udp;
        _config.TcpControlPort = tcp;
        _config.FailOpenTimeoutSeconds = failOpen;
        _config.DnsRefreshIntervalSeconds = dnsRefresh;
        return true;
    }

    private void BtnExportStudent_Click(object sender, RoutedEventArgs e)
    {
        if (!ApplyFields(out var err))
        {
            MessageBox.Show(this, err, "输入有误", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var sfd = new SaveFileDialog
        {
            FileName = "student-config.json",
            Filter = "JSON 配置文件 (*.json)|*.json"
        };
        if (sfd.ShowDialog(this) == true)
        {
            _config.ExportStudentConfig(sfd.FileName, TxtPinnedIp.Text, TxtAdminPwd.Text);
            MessageBox.Show(this,
                $"已导出到：\n{sfd.FileName}\n\n在学生机上以【管理员身份】执行：\nExamNetStudent.exe --install --config student-config.json",
                "导出成功", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void BtnSave_Click(object sender, RoutedEventArgs e)
    {
        if (!ApplyFields(out var err))
        {
            MessageBox.Show(this, err, "输入有误", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        DialogResult = true;
    }
}
