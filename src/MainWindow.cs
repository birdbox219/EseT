using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace EseTriage {
    public class MainWindow : Form {
        static readonly Color Navy=Color.FromArgb(19,40,60), Green=Color.FromArgb(0,107,92), Gray=Color.FromArgb(77,96,113);
        TextBox source,output,logs,caseId,activity;
        CheckBox deep,vss;
        ComboBox mode;
        Panel inputs;
        Button start,stop,report,folder;
        Label state,explain;
        ProgressBar bar;
        Job active;
        string last;
        const AnchorStyles Wide=AnchorStyles.Top|AnchorStyles.Left|AnchorStyles.Right;
        T Add<T>(Control parent,T c,int x,int y,int w,int h) where T:Control {
            c.SetBounds(x,y,w,h);parent.Controls.Add(c);return c;
        }
        Label TextAt(Control parent,string s,int x,int y,int w,int h,float size,Color color,bool bold=false) {
            return Add(parent,new Label{Text=s,ForeColor=color,Font=new Font("Segoe UI",size,bold?FontStyle.Bold:FontStyle.Regular),
                TextAlign=ContentAlignment.MiddleLeft,UseMnemonic=false,AutoEllipsis=true},x,y,w,h);
        }
        Button ActionAt(Control parent,string text,int x,int y,int w,Action run,bool primary=false) {
            var b=Add(parent,new Button{Text=text,FlatStyle=FlatStyle.Flat,Cursor=Cursors.Hand,
                BackColor=primary?Green:Color.White,ForeColor=primary?Color.White:Navy,Font=new Font("Segoe UI",9.4f,FontStyle.Bold)},x,y,w,34);
            b.FlatAppearance.BorderColor=primary?Green:Color.FromArgb(193,207,217);
            b.Click+=(s,e)=>run();return b;
        }
        TextBox PathRow(string label,int y,bool file) {
            TextAt(inputs,label,20,y,128,32,9.5f,Navy,true);
            var entry=Add(inputs,new TextBox{AllowDrop=true},150,y+4,file?500:590,26);entry.Anchor=Wide;
            entry.DragEnter+=(s,e)=>{if(e.Data.GetDataPresent(DataFormats.FileDrop))e.Effect=DragDropEffects.Copy;};
            entry.DragDrop+=(s,e)=>{entry.Text=((string[])e.Data.GetData(DataFormats.FileDrop))[0];};
            var browse=ActionAt(inputs,"Folder…",750,y,90,()=>{
                using(var dialog=new FolderBrowserDialog{Description=label,ShowNewFolderButton=entry==output}) {
                    if(Directory.Exists(entry.Text))dialog.SelectedPath=entry.Text;
                    if(dialog.ShowDialog(this)==DialogResult.OK)entry.Text=dialog.SelectedPath;
                }
            });
            browse.Anchor=AnchorStyles.Top|AnchorStyles.Right;
            if(file)ActionAt(inputs,"File…",660,y,82,()=>{
                using(var d=new OpenFileDialog{Title="Choose one ESE database",Filter="All files|*.*"}){
                    if(d.ShowDialog(this)==DialogResult.OK)entry.Text=d.FileName;
                }
            }).Anchor=browse.Anchor;
            return entry;
        }
        public MainWindow() {
            Text="EseTriage   /   ESE database recovery";
            Font=new Font("Segoe UI",10f);BackColor=Color.FromArgb(241,245,248);ForeColor=Navy;
            AutoScaleMode=AutoScaleMode.Dpi; AutoScaleDimensions=new SizeF(96,96);
            ClientSize=new Size(908,704);MinimumSize=Size;StartPosition=FormStartPosition.CenterScreen;
            var top=Add(this,new Panel{BackColor=Navy},0,0,908,78);top.Anchor=Wide;
            top.Paint+=(s,e)=>{
                e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
                using(var pen=new Pen(Color.FromArgb(96,226,195),2)) {
                    e.Graphics.DrawEllipse(pen,28,19,35,13);
                    foreach(int y in new[]{30,41})e.Graphics.DrawArc(pen,28,y,35,13,0,180);
                    foreach(int x in new[]{28,63})e.Graphics.DrawLine(pen,x,26,x,48);
                }
            };
            TextAt(top,"EseTriage",80,8,250,37,19,Color.White,true);
            TextAt(top,"Forensic ESE discovery and recovery",82,43,490,23,10,Color.FromArgb(195,217,232));
            TextAt(top,"WORKING COPIES ONLY",673,20,214,36,9,Color.FromArgb(106,226,203),true).Anchor=AnchorStyles.Top|AnchorStyles.Right;
            inputs=Add(this,new Panel{BackColor=Color.White},24,94,860,313);inputs.Anchor=Wide;
            source=PathRow("Evidence source",16,true);
            output=PathRow("Output folder",58,false);
            logs=PathRow("Log override",100,false);
            TextAt(inputs,"Leave blank to find matching logs automatically.",150,132,650,23,9,Gray);
            TextAt(inputs,"Case ID",20,159,125,31,9.5f,Navy,true);
            caseId=Add(inputs,new TextBox(),150,162,224,27);
            TextAt(inputs,"Operation",395,159,95,30,9.5f,Navy,true);
            mode=Add(inputs,new ComboBox{DropDownStyle=ComboBoxStyle.DropDownList},492,162,348,27);mode.Anchor=Wide;
            mode.Items.AddRange(new[]{"Soft recovery","Inventory only","Lossy recovery  /  single file","Hard repair  /  single file"});
            deep=Add(inputs,new CheckBox{Text="Scan every file signature"},150,201,285,28);
            vss=Add(inputs,new CheckBox{Text="Create live snapshot (VSS, admin only)"},492,201,348,28);
            var hint=Add(inputs,new Panel{BackColor=Color.FromArgb(234,246,244)},20,239,820,59);hint.Anchor=Wide;
            explain=TextAt(hint,"",14,2,792,54,9.5f,Green);explain.Anchor=Wide;
            mode.SelectedIndexChanged+=(s,e)=>{
                explain.ForeColor=mode.SelectedIndex<2?Green:Color.Maroon;
                explain.Text=new[]{
                    "Select a mounted drive, folder or file. Source files are hashed and copied before replay. Choose a separate output location with space for the copies.",
                    "Review database headers and log matches without replay. Inventory creates reports only and does not hash entire files.",
                    "May discard committed data. Only available for a single dirty database with matching logs. Review the original soft recovery result first.",
                    "Last resort. Hard repair can discard records and rebuild internal structures. Choose a single database and keep the original evidence."
                }[mode.SelectedIndex];
            };mode.SelectedIndex=0;
            state=TextAt(this,"Ready",24,415,490,40,11,Navy,true);state.Anchor=Wide;
            stop=ActionAt(this,"Stop",637,418,88,()=>{if(active!=null){active.Stop=true;stop.Enabled=false;state.Text="Stopping after the current operation…";}});
            start=ActionAt(this,"Start",734,418,150,Begin,true);
            start.Anchor=stop.Anchor=AnchorStyles.Right|AnchorStyles.Top;stop.Enabled=false;
            bar=Add(this,new ProgressBar{Style=ProgressBarStyle.Blocks},24,463,860,5);bar.Anchor=Wide;
            activity=Add(this,new TextBox{Multiline=true,ReadOnly=true,ScrollBars=ScrollBars.Vertical,BackColor=Color.White,
                ForeColor=Navy,BorderStyle=BorderStyle.FixedSingle,Font=new Font("Consolas",9.5f),Text="Activity and recovery results will appear here."},24,480,860,155);
            activity.Anchor=Wide|AnchorStyles.Bottom;
            TextAt(this,"EseTriage  1.0.0",24,649,300,34,9,Gray).Anchor=AnchorStyles.Bottom|AnchorStyles.Left;
            folder=ActionAt(this,"Open case folder",556,649,159,()=>Open(last));
            report=ActionAt(this,"View report",725,649,159,()=>Open(Path.Combine(last,"report.html")));
            folder.Anchor=report.Anchor=AnchorStyles.Right|AnchorStyles.Bottom;
            folder.Enabled=report.Enabled=false;
            FormClosing+=(s,e)=>{if(active!=null){e.Cancel=true;MessageBox.Show(this,"Click Stop and wait for the current operation to finish before closing.");}};
        }
        void Open(string path){
            try{Process.Start(new ProcessStartInfo(path){UseShellExecute=true});}
            catch(Exception ex){MessageBox.Show(this,ex.Message);}
        }
        void LogLine(string message) {
            if(InvokeRequired){BeginInvoke(new Action<string>(LogLine),message);return;}
            if(activity.TextLength>60000)activity.Clear();
            activity.AppendText(DateTime.Now.ToString("HH:mm:ss")+"  "+message+Environment.NewLine);
        }
        async void Begin() {
            var opts=new Options{Source=source.Text.Trim().Trim('"'),Output=output.Text.Trim().Trim('"'),Logs=logs.Text.Trim().Trim('"'),
                CaseId=caseId.Text.Trim(),Mode=new[]{"recover","scan","lossy","repair"}[mode.SelectedIndex],Deep=deep.Checked,Snapshot=vss.Checked};
            if(opts.Risky) {
                if(MessageBox.Show(this,"Run "+mode.Text+" on a copy of\r\n"+opts.Source+"?\r\n\r\nThis may permanently discard records from the derivative. Accept data loss?",
                    "Confirm destructive processing",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
                opts.Confirmation="ACCEPT-DATA-LOSS";
            }
            if(opts.Snapshot && MessageBox.Show(this,"Create and remove a VSS snapshot? This changes the live Windows host. Never select this on a mounted evidence image.",
                "Live acquisition",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
            inputs.Enabled=start.Enabled=folder.Enabled=report.Enabled=false;stop.Enabled=true;
            state.Text="Working…";activity.Clear();bar.Style=ProgressBarStyle.Marquee;
            try {
                active=new Job(opts,new Engine(),LogLine);
                int code=await Task.Run(()=>active.Run());
                state.Text=code==3?"Stopped  /  partial report":code==0?"Complete  /  "+active.Results.Count+" passed":"Review needed  /  see report";
            } catch(Exception ex){state.Text="Could not complete";LogLine(ex.Message);}
            finally {
                last=active==null?"":active.Root;active=null;
                inputs.Enabled=start.Enabled=true;stop.Enabled=false;
                folder.Enabled=Directory.Exists(last);report.Enabled=folder.Enabled && File.Exists(Path.Combine(last,"report.html"));
                bar.Style=ProgressBarStyle.Blocks;bar.Value=0;
            }
        }
    }
}
