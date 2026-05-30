using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Interop;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32;

namespace DllInjector
{
    public class InjectorConfig
    {
        public List<string> DllPaths { get; set; } = new List<string>();
        public bool StealthMode { get; set; }
        public bool CloseAfterInjection { get; set; }
        public bool AutoInject { get; set; }
    }

    public class ProcessItem
    {
        public string ProcessName { get; set; } = string.Empty;
        public int Id { get; set; }
    }

    public partial class MainWindow : Window
    {
        [DllImport("user32.dll")]
        public static extern uint SetWindowDisplayAffinity(IntPtr hwnd, uint affinity);

        private const uint WDA_NONE = 0x00000000;
        private const uint WDA_EXCLUDEFROMCAPTURE = 0x00000011;

        public ObservableCollection<string> SelectedDlls { get; set; } = new ObservableCollection<string>();
        private List<ProcessItem> _allProcesses = new List<ProcessItem>();
        private ProcessItem? _selectedProcess;

        public MainWindow()
        {
            InitializeComponent();
            DllListBox.ItemsSource = SelectedDlls;
            StartLoadingAnimation();
            RefreshProcessList();
        }

        private async void StartLoadingAnimation()
        {
            // Simple simulated loading animation
            for (int i = 0; i <= 100; i += 2)
            {
                ProgressBar.Width = (i / 100.0) * 150;
                await System.Threading.Tasks.Task.Delay(20);
            }

            // Fade out loading screen and show main content
            var fadeOut = new System.Windows.Media.Animation.DoubleAnimation(0, TimeSpan.FromMilliseconds(500));
            var fadeIn = new System.Windows.Media.Animation.DoubleAnimation(1, TimeSpan.FromMilliseconds(500));

            LoadingOverlay.BeginAnimation(UIElement.OpacityProperty, fadeOut);
            MainContentGrid.BeginAnimation(UIElement.OpacityProperty, fadeIn);

            await System.Threading.Tasks.Task.Delay(500);
            LoadingOverlay.Visibility = Visibility.Collapsed;
        }

        private void RefreshProcessList()
        {
            try
            {
                _allProcesses = Process.GetProcesses()
                    .OrderBy(p => p.ProcessName)
                    .Select(p => new ProcessItem { ProcessName = p.ProcessName, Id = p.Id })
                    .ToList();
                UpdateProcessListDisplay();
            }
            catch (Exception ex)
            {
                StatusTextBlock.Text = "Error refreshing processes: " + ex.Message;
            }
        }

        private void UpdateProcessListDisplay()
        {
            string filter = ProcessSearchTextBox?.Text?.ToLower() ?? "";
            if (string.IsNullOrWhiteSpace(filter))
            {
                ProcessListBox.ItemsSource = _allProcesses;
            }
            else
            {
                ProcessListBox.ItemsSource = _allProcesses
                    .Where(p => p.ProcessName.ToLower().Contains(filter) || p.Id.ToString().Contains(filter))
                    .ToList();
            }
        }

        private void ProcessSearchTextBox_TextChanged(object sender, TextChangedEventArgs e)
        {
            UpdateProcessListDisplay();
        }

        private void OpenProcessPopup_Click(object sender, RoutedEventArgs e)
        {
            RefreshProcessList();
            ProcessPopupOverlay.Visibility = Visibility.Visible;
            ProcessSearchTextBox.Focus();
        }

        private void CloseProcessPopup_Click(object sender, RoutedEventArgs e)
        {
            ProcessPopupOverlay.Visibility = Visibility.Collapsed;
        }

        private void ConfirmProcessSelection_Click(object sender, RoutedEventArgs e)
        {
            if (ProcessListBox.SelectedItem is ProcessItem selected)
            {
                _selectedProcess = selected;
                SelectedProcessTextBlock.Text = selected.ProcessName;
                SelectedPidTextBlock.Text = $"PID: {selected.Id}";
                ProcessPopupOverlay.Visibility = Visibility.Collapsed;
                SetStatus($"Selected: {selected.ProcessName}", Brushes.LightGreen);
            }
        }

        private void CloseButton_Click(object sender, RoutedEventArgs e)
        {
            Application.Current.Shutdown();
        }

        private void MinimizeButton_Click(object sender, RoutedEventArgs e)
        {
            this.WindowState = WindowState.Minimized;
        }

        private void RefreshButton_Click(object sender, RoutedEventArgs e)
        {
            RefreshProcessList();
            StatusTextBlock.Text = "Process list refreshed.";
            StatusTextBlock.Foreground = Brushes.Gray;
        }

        private void AddDllButton_Click(object sender, RoutedEventArgs e)
        {
            OpenFileDialog openFileDialog = new OpenFileDialog();
            openFileDialog.Filter = "DLL files (*.dll)|*.dll|All files (*.*)|*.*";
            openFileDialog.Multiselect = true;
            if (openFileDialog.ShowDialog() == true)
            {
                foreach (string file in openFileDialog.FileNames)
                {
                    if (!SelectedDlls.Contains(file))
                    {
                        SelectedDlls.Add(file);
                    }
                }
            }
        }

        private void RemoveDllButton_Click(object sender, RoutedEventArgs e)
        {
            if (DllListBox.SelectedItem != null)
            {
                SelectedDlls.Remove((string)DllListBox.SelectedItem);
            }
        }

        private void InjectButton_Click(object sender, RoutedEventArgs e)
        {
            if (_selectedProcess == null)
            {
                SetStatus("Please select a target process.", Brushes.OrangeRed);
                return;
            }

            if (SelectedDlls.Count == 0)
            {
                SetStatus("Please add at least one DLL file.", Brushes.OrangeRed);
                return;
            }

            int successCount = 0;
            List<string> failures = new List<string>();

            foreach (string dllPath in SelectedDlls)
            {
                if (!File.Exists(dllPath))
                {
                    failures.Add($"{Path.GetFileName(dllPath)} (Not found)");
                    continue;
                }

                try
                {
                    var result = Injector.Inject(_selectedProcess.Id, dllPath);
                    if (result.Success)
                        successCount++;
                    else
                        failures.Add($"{Path.GetFileName(dllPath)} ({result.Message})");
                }
                catch (Exception ex)
                {
                    failures.Add($"{Path.GetFileName(dllPath)} ({ex.Message})");
                }
            }

            if (failures.Count == 0)
            {
                SetStatus($"Successfully injected {successCount} DLL(s)!", Brushes.LightGreen);
            }
            else
            {
                string errorMsg = $"Injected: {successCount}, Failed: {failures.Count}.";
                SetStatus(errorMsg, Brushes.OrangeRed);
                MessageBox.Show("Failures:\n" + string.Join("\n", failures), "Injection Summary", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private void SetStatus(string message, Brush color)
        {
            StatusTextBlock.Text = message;
            StatusTextBlock.Foreground = color;
        }

        private void GithubButton_Click(object sender, RoutedEventArgs e)
        {
            Process.Start(new ProcessStartInfo("https://github.com/grejlovescode") { UseShellExecute = true });
        }

        private void DiscordButton_Click(object sender, RoutedEventArgs e)
        {
            Process.Start(new ProcessStartInfo("https://discord.gg/g9c3r59bhb") { UseShellExecute = true });
        }

        private void StealthMode_Checked(object sender, RoutedEventArgs e)
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE);
            this.ShowInTaskbar = false;
            SetStatus("Stealth Mode: Full Hide Enabled", Brushes.LightBlue);
        }

        private void StealthMode_Unchecked(object sender, RoutedEventArgs e)
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            SetWindowDisplayAffinity(hwnd, WDA_NONE);
            this.ShowInTaskbar = true;
            SetStatus("Stealth Mode: Visible", Brushes.Gray);
        }

        private void SaveConfigButton_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                var config = new InjectorConfig
                {
                    DllPaths = SelectedDlls.ToList(),
                    StealthMode = StealthModeCheckbox.IsChecked ?? false,
                    CloseAfterInjection = CloseAfterInjectionCheckbox.IsChecked ?? false,
                    AutoInject = AutoInjectCheckbox.IsChecked ?? false
                };

                string json = JsonSerializer.Serialize(config, new JsonSerializerOptions { WriteIndented = true });
                File.WriteAllText("config.json", json);
                SetStatus("Configuration saved to config.json", Brushes.LightGreen);
            }
            catch (Exception ex)
            {
                SetStatus("Failed to save config: " + ex.Message, Brushes.OrangeRed);
            }
        }

        private void LoadConfigButton_Click(object sender, RoutedEventArgs e)
        {
            if (!File.Exists("config.json"))
            {
                SetStatus("No config.json found", Brushes.OrangeRed);
                return;
            }

            try
            {
                string json = File.ReadAllText("config.json");
                var config = JsonSerializer.Deserialize<InjectorConfig>(json);

                if (config != null)
                {
                    SelectedDlls.Clear();
                    foreach (var path in config.DllPaths)
                    {
                        SelectedDlls.Add(path);
                    }

                    StealthModeCheckbox.IsChecked = config.StealthMode;
                    CloseAfterInjectionCheckbox.IsChecked = config.CloseAfterInjection;
                    AutoInjectCheckbox.IsChecked = config.AutoInject;

                    SetStatus("Configuration loaded", Brushes.LightGreen);
                }
            }
            catch (Exception ex)
            {
                SetStatus("Failed to load config: " + ex.Message, Brushes.OrangeRed);
            }
        }

        // Allow dragging the window
        protected override void OnMouseLeftButtonDown(System.Windows.Input.MouseButtonEventArgs e)
        {
            base.OnMouseLeftButtonDown(e);
            if (e.ButtonState == System.Windows.Input.MouseButtonState.Pressed)
            {
                DragMove();
            }
        }
    }
}
