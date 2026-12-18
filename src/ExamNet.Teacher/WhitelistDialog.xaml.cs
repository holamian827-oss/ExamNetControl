using System.IO;
using System.Windows;
using ExamNet.Shared;
using Microsoft.Win32;

namespace ExamNet.Teacher;

public partial class WhitelistDialog : Window
{
    public List<string> ResultLines { get; private set; } = new();

    public WhitelistDialog(IEnumerable<string> initialLines)
    {
        InitializeComponent();
        EditorBox.Text = string.Join(Environment.NewLine, initialLines);
    }

    private List<string> GetLines() =>
        EditorBox.Text.Replace("\r\n", "\n").Split('\n').ToList();

    private void ShowValidation()
    {
        var parsed = WhitelistParser.ParseLines(GetLines());
        if (parsed.Warnings.Count > 0)
        {
            WarningBorder.Visibility = Visibility.Visible;
            WarningText.Text = $"已识别 {parsed.Entries.Count} 条有效规则。注意：\n" + string.Join("\n", parsed.Warnings.Take(6));
            if (parsed.Warnings.Count > 6)
                WarningText.Text += $"\n...（另有 {parsed.Warnings.Count - 6} 条提示）";
        }
        else
        {
            WarningBorder.Visibility = Visibility.Visible;
            WarningText.Text = $"校验通过，共识别 {parsed.Entries.Count} 条有效白名单规则。";
        }
    }

    private void BtnValidate_Click(object sender, RoutedEventArgs e) => ShowValidation();

    private void BtnImport_Click(object sender, RoutedEventArgs e)
    {
        var ofd = new OpenFileDialog { Filter = "文本文件 (*.txt)|*.txt|所有文件 (*.*)|*.*" };
        if (ofd.ShowDialog(this) == true)
        {
            EditorBox.Text = File.ReadAllText(ofd.FileName);
            ShowValidation();
        }
    }

    private void BtnExport_Click(object sender, RoutedEventArgs e)
    {
        var sfd = new SaveFileDialog { Filter = "文本文件 (*.txt)|*.txt", FileName = "whitelist-template.txt" };
        if (sfd.ShowDialog(this) == true)
        {
            File.WriteAllText(sfd.FileName, EditorBox.Text);
            MessageBox.Show(this, "白名单模板已导出。", "提示", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void BtnSave_Click(object sender, RoutedEventArgs e)
    {
        ResultLines = GetLines();
        DialogResult = true;
    }
}
