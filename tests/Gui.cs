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
            var rows=Get<ListView>("grid");
            if(rows.Items.Count!=1 || !((Finding)rows.Items[0].Tag).Eligible) throw new Exception("Expected one eligible ESE file");
            rows.Items[0].Checked=true;
            Application.DoEvents();
            if(!Get<Button>("analyze").Enabled)throw new Exception("Checkbox analysis unavailable");
            if(!Get<Button>("chosen").Enabled)throw new Exception("Checkbox recovery unavailable");
            if(args.Length>2) {
                bool analysis=args[2]=="analyze";
                Get<Button>(analysis?"analyze":"chosen").PerformClick();
                timeout=DateTime.UtcNow.AddSeconds(100);
                while(!Get<Button>("start").Enabled && DateTime.UtcNow<timeout) {
                    Application.DoEvents(); System.Threading.Thread.Sleep(10);
                }
                Console.WriteLine(Get<TextBox>("activity").Text);
                if(!Get<Button>("report").Enabled || rows.Items.Count!=1 || ((Finding)rows.Items[0].Tag).Status!=(analysis?"Parsed":"Recovered"))
                    throw new Exception("Selected native recovery failed. Rows "+rows.Items.Count+" status "+
                        (rows.Items.Count==0?"missing":((Finding)rows.Items[0].Tag).Status)+" report "+
                        Get<Button>("report").Enabled+" state "+Get<Label>("state").Text);
                if(analysis && !File.Exists(Path.Combine(Get<string>("last"),"0001","parsed","Schema.csv")))
                    throw new Exception("GUI analysis did not export the schema");
                Console.WriteLine(analysis?"PASS checked GUI analysis":"PASS checked GUI soft recovery");
            }
            window.Close();
        }
    }
}
