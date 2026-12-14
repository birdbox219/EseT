using System;
using System.Reflection;
using System.Windows.Forms;
using System.IO;
using EseTriage;
class Gui {
    static MainWindow window;
    static T Get<T>(string field){return (T)typeof(MainWindow).GetField(field,BindingFlags.Instance|BindingFlags.NonPublic).GetValue(window);}
    [STAThread]static void Main(string[] args) {
        Application.EnableVisualStyles();
        using(window=new MainWindow()) {
            window.Show();
            Get<TextBox>("source").Text=args[0];
            Get<TextBox>("output").Text=args[1];
            Get<ComboBox>("mode").SelectedIndex=1;
            Get<Button>("start").PerformClick();
            var timeout=DateTime.UtcNow.AddSeconds(40);
            while(!Get<Button>("start").Enabled && DateTime.UtcNow<timeout) {
                Application.DoEvents(); System.Threading.Thread.Sleep(10);
            }
            Console.WriteLine(Get<TextBox>("activity").Text);
            if(!Get<Button>("report").Enabled || !File.Exists(Path.Combine(Get<string>("last"),"report.html")) ||
               !Get<Label>("state").Text.StartsWith("Complete")) throw new Exception("GUI scan failed");
            Console.WriteLine("PASS graphical inventory and report");
            window.Close();
        }
    }
}
