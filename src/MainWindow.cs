using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace EseTriage {
    public class MainWindow : Form {
        static readonly Color Navy=Color.FromArgb(19,40,60), Green=Color.FromArgb(0,107,92), Gray=Color.FromArgb(77,96,113);
        TextBox source,output,logs,caseId,activity;
        CheckBox vss;
        ComboBox scope;
        ListView grid;
        Button chosen,analyze,all;
        Label counts,image;
        TabControl tabs;
        TextBox detail;
        bool selectable;
        int eseCount,sqliteCount,readyCount,reviewCount,recoveredCount;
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
                using(var d=new OpenFileDialog{Title="Choose one ESE or SQLite database",Filter="All files|*.*"}){
                    if(d.ShowDialog(this)==DialogResult.OK)entry.Text=d.FileName;
                }
            }).Anchor=browse.Anchor;
            return entry;
        }
        public MainWindow() {
            Text="EseTriage   /   ESE database recovery";
            Font=new Font("Segoe UI",10f);BackColor=Color.FromArgb(241,245,248);ForeColor=Navy;
            AutoScaleMode=AutoScaleMode.Dpi; AutoScaleDimensions=new SizeF(96,96);
            ClientSize=new Size(908,706);MinimumSize=Size;StartPosition=FormStartPosition.CenterScreen;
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
            image=TextAt(top,"IMAGE OS   /   Awaiting inventory",384,18,495,40,10,Color.FromArgb(106,226,203),true);
            image.TextAlign=ContentAlignment.MiddleRight;image.Anchor=Wide;
            inputs=Add(this,new Panel{BackColor=Color.White},24,88,860,260);inputs.Anchor=Wide;
            source=PathRow("Evidence source",16,true);
            output=PathRow("Output folder",58,false);
            logs=PathRow("Log override",100,false);

            TextAt(inputs,"Case ID",20,141,125,31,9.5f,Navy,true);
            caseId=Add(inputs,new TextBox(),150,143,224,27);
            TextAt(inputs,"Operation",395,141,95,30,9.5f,Navy,true);
            mode=Add(inputs,new ComboBox{DropDownStyle=ComboBoxStyle.DropDownList},492,143,348,27);mode.Anchor=Wide;
            mode.Items.AddRange(new[]{"Soft recovery","Inventory only","Lossy recovery  /  single file","Hard repair  /  single file","Analyze  /  soft recovery + parse","Parse copies  /  no ESE replay"});
            TextAt(inputs,"Scan scope",20,177,125,31,9.5f,Navy,true);
            scope=Add(inputs,new ComboBox{DropDownStyle=ComboBoxStyle.DropDownList},150,180,224,27);
            scope.Items.AddRange(new[]{"Common file types","Known locations (root)","Every file signature"});scope.SelectedIndex=0;
            vss=Add(inputs,new CheckBox{Text="Create live snapshot (VSS, admin only)"},492,178,348,28);
            var hint=Add(inputs,new Panel{BackColor=Color.FromArgb(234,246,244)},20,212,820,42);hint.Anchor=Wide;
            explain=TextAt(hint,"",10,1,800,40,9.2f,Green);explain.Anchor=Wide;
            mode.SelectedIndexChanged+=(s,e)=>{
                explain.ForeColor=mode.SelectedIndex!=2 && mode.SelectedIndex!=3?Green:Color.Maroon;
                explain.Text=new[]{
                    "Process all discovered ESE files on copies. For selective recovery, start with Inventory only. SQLite is detected separately.",
                    "Choose a source and separate output. Leave Log override blank for automatic matching. Check files to recover or analyze.",
                    "May discard committed data. Only available for a single dirty database with matching logs. Review the original soft recovery result first.",
                    "Last resort. Hard repair can discard records and rebuild internal structures. Choose a single database and keep the original evidence.",
                    "Recover ESE copies when needed, then export records from clean ESE and SQLite copies as CSV and text.",
                    "Read verified ESE and SQLite copies directly. Dirty ESE databases may have missing or inconsistent records."
                }[mode.SelectedIndex];
                if(start!=null)start.Text=mode.SelectedIndex==1?"Scan":"Run operation";
            };mode.SelectedIndex=1;
            state=TextAt(this,"Ready",24,352,500,37,10,Navy,true);state.Anchor=Wide;
            stop=ActionAt(this,"Stop",637,354,88,()=>{if(active!=null){active.Stop=true;stop.Enabled=false;state.Text="Stopping after the current operation…";}});
            start=ActionAt(this,"Scan",734,354,150,()=>Begin(false),true);
            start.Anchor=stop.Anchor=AnchorStyles.Right|AnchorStyles.Top;stop.Enabled=false;
            bar=Add(this,new ProgressBar{Style=ProgressBarStyle.Blocks},24,395,860,4);bar.Anchor=Wide;
            counts=TextAt(this,"No artifacts yet",24,403,860,28,10,Green,true);counts.Anchor=Wide;
            tabs=Add(this,new TabControl(),24,435,860,209);tabs.Anchor=Wide|AnchorStyles.Bottom;
            var results=new TabPage("Artifacts");var logTab=new TabPage("Activity");tabs.TabPages.AddRange(new[]{results,logTab});
            grid=new ListView{View=View.Details,FullRowSelect=true,HideSelection=false,CheckBoxes=true,MultiSelect=false,
                ShowItemToolTips=true,BorderStyle=BorderStyle.None,Dock=DockStyle.Fill,Font=new Font("Segoe UI",9.5f)};
            grid.Columns.Add("Artifact",176);grid.Columns.Add("Format",73);grid.Columns.Add("Result",128);
            grid.Columns.Add("Profile",100);grid.Columns.Add("File",172);grid.Columns.Add("Original state",145);grid.Columns.Add("SID",300);grid.Columns.Add("Source",650);
            detail=new TextBox{BorderStyle=BorderStyle.None,Multiline=true,ReadOnly=true,Dock=DockStyle.Bottom,Height=52,
                ScrollBars=ScrollBars.Vertical,BackColor=Color.White,ForeColor=Gray,Font=new Font("Segoe UI",9.3f),
                Text="Select a row to see its source path, forensic description and suggested parser."};
            results.Controls.Add(grid);results.Controls.Add(detail);
            grid.SelectedIndexChanged+=(s,e)=>{
                if(grid.SelectedItems.Count==0)return;
                var f=(Finding)grid.SelectedItems[0].Tag;
                detail.Text=f.Source+"  |  "+f.Association+" "+f.Sid+Environment.NewLine+f.Description+"  Suggested parser  ·  "+f.Parser+
                    (f.Detail==""?"":Environment.NewLine+f.Detail);
            };
            grid.ItemCheck+=(s,e)=>{
                if(e.NewValue==CheckState.Checked && (!selectable || !CanAnalyze((Finding)grid.Items[e.Index].Tag)))e.NewValue=CheckState.Unchecked;
                if(IsHandleCreated)BeginInvoke(new Action(RefreshSelection));
            };
            activity=new TextBox{Multiline=true,ReadOnly=true,ScrollBars=ScrollBars.Vertical,BackColor=Color.White,
                ForeColor=Navy,BorderStyle=BorderStyle.None,Font=new Font("Consolas",9.5f),Dock=DockStyle.Fill};
            logTab.Controls.Add(activity);
            all=ActionAt(this,"Check ready",24,656,128,()=>{
                bool check=grid.CheckedItems.Count<readyCount+sqliteCount;
                foreach(ListViewItem r in grid.Items)if(CanAnalyze((Finding)r.Tag))r.Checked=check;
            });
            chosen=ActionAt(this,"Recover checked",161,656,187,()=>Begin(true),true);
            analyze=ActionAt(this,"Analyze checked",357,656,182,()=>Begin(true,true));
            analyze.Anchor=all.Anchor=chosen.Anchor=AnchorStyles.Bottom|AnchorStyles.Left;
            analyze.Enabled=all.Enabled=chosen.Enabled=false;
            folder=ActionAt(this,"Open case folder",556,656,159,()=>Open(last));
            report=ActionAt(this,"View report",725,656,159,()=>Open(Path.Combine(last,"report.html")));
            folder.Anchor=report.Anchor=AnchorStyles.Right|AnchorStyles.Bottom;
            folder.Enabled=report.Enabled=false;
            source.TextChanged+=InvalidateScan;logs.TextChanged+=InvalidateScan;vss.CheckedChanged+=InvalidateScan;
            scope.SelectedIndexChanged+=InvalidateScan;mode.SelectedIndexChanged+=InvalidateScan;
            ClientSize=new Size(1060,Math.Max(706,Math.Min(Screen.PrimaryScreen.WorkingArea.Height-62,810)));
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
        void InvalidateScan(object sender,EventArgs e) {
            if(!selectable)return;
            selectable=false;
            foreach(ListViewItem item in grid.CheckedItems.Cast<ListViewItem>().ToArray())item.Checked=false;
            RefreshSelection();state.Text="Settings changed. Scan again to select files.";
        }
        static bool CanAnalyze(Finding f){return f.Eligible||f.Family=="SQLite";}
        void RefreshSelection() {
            int count=grid.CheckedItems.Count;
            all.Enabled=selectable && readyCount+sqliteCount>0;
            analyze.Enabled=selectable && count>0;
            chosen.Enabled=analyze.Enabled && grid.CheckedItems.Cast<ListViewItem>().All(r=>((Finding)r.Tag).Eligible);
            all.Text=count>0 && count==readyCount+sqliteCount?"Clear checks":"Check ready";
            chosen.Text="Recover checked"+(count>0?" ("+count+")":"");
        }
        void Display(Finding f) {

            if(f.Family=="ESE")eseCount++;else sqliteCount++;
            if(f.Eligible)readyCount++;
            bool recovered=f.Status=="Recovered"||f.Status=="Already clean";
            if(recovered)recoveredCount++;
            bool warning=!f.Eligible && !recovered && f.Status!="Detection only" && f.Status!="Parsed" && f.Status!="Not selected";
            if(warning)reviewCount++;
            counts.Text=String.Format("ESE   {0}        SQLite   {1}        Ready   {2}        Verified clean   {3}        Review   {4}",
                eseCount,sqliteCount,readyCount,recoveredCount,reviewCount);
        }
        void AddRow(Finding f) {
            var row=new ListViewItem(new[]{f.Kind,f.Family,f.Status,f.Profile,Path.GetFileName(f.Source),f.State,f.Sid,f.Source});
            row.Tag=f;row.ToolTipText=f.Source+Environment.NewLine+f.Detail;
            row.ForeColor=f.Status=="Parsed"||f.Eligible||f.Status=="Recovered"||f.Status=="Already clean"?Green:
                f.Status=="Detection only"||f.Status=="Not selected"?Gray:Color.Maroon;
            grid.Items.Add(row);
        }
        async void Begin(bool selected,bool parseRecords=false) {
            var opts=new Options{Source=source.Text.Trim().Trim('"'),Output=output.Text.Trim().Trim('"'),Logs=logs.Text.Trim().Trim('"'),
                CaseId=caseId.Text.Trim(),Mode=new[]{"recover","scan","lossy","repair","analyze","parse"}[mode.SelectedIndex],Deep=scope.SelectedIndex==2,Known=scope.SelectedIndex==1,Snapshot=vss.Checked};
            if(selected) {
                if(!selectable || grid.CheckedItems.Count==0)return;
                opts.Mode=parseRecords?"analyze":"recover";
                foreach(ListViewItem r in grid.CheckedItems) {
                    var f=(Finding)r.Tag;
                    if(parseRecords?!CanAnalyze(f):!f.Eligible)return;
                    opts.Selected[f.Source]=f.Family=="SQLite"?"SQLite":f.DatabaseId;
                }
            }
            if(opts.Risky) {
                if(MessageBox.Show(this,"Run "+mode.Text+" on a copy of\r\n"+opts.Source+"?\r\n\r\nThis may permanently discard records from the derivative. Accept data loss?",
                    "Confirm destructive processing",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
                opts.Confirmation="ACCEPT-DATA-LOSS";
            }
            if(opts.Snapshot && MessageBox.Show(this,"Create and remove a VSS snapshot? This changes the live Windows host. Never select this on a mounted evidence image.",
                "Live acquisition",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
            try {opts.Validate();}catch(Exception ex){state.Text=ex.Message;LogLine(ex.Message);tabs.SelectedIndex=1;return;}
            inputs.Enabled=start.Enabled=folder.Enabled=report.Enabled=selectable=chosen.Enabled=analyze.Enabled=all.Enabled=false;stop.Enabled=true;
            grid.Items.Clear();detail.Text="";tabs.SelectedIndex=1;
            eseCount=sqliteCount=readyCount=recoveredCount=reviewCount=0;counts.Text="Scanning source…";
            image.Text="IMAGE OS   /   Checking evidence";
            state.Text="Working…";activity.Clear();bar.Style=ProgressBarStyle.Marquee;
            try {
                active=new Job(opts,new Engine(),LogLine);
                active.OnFinding=f=>Invoke(new Action<Finding>(Display),f);
                int code=await Task.Run(()=>active.Run());
                // Bind one completed result set on the UI thread before enabling selection.
                grid.BeginUpdate();
                try {
                    grid.Items.Clear();
                    foreach(var f in active.Findings)AddRow(f);
                } finally {grid.EndUpdate();}
                image.Text="IMAGE OS   /   "+active.Image.Windows;
                selectable=opts.Mode=="scan" && code!=3;
                if(grid.Items.Count>0){tabs.SelectedIndex=0;grid.Items[0].Selected=true;}
                else counts.Text="No recognized artifacts. Check Activity for details.";

                var srum=active.Coverage.FirstOrDefault(c=>c.Artifact=="SRUM");
                if(srum!=null)counts.Text+="      SRUM   "+srum.Status;
                state.Text=code==3?"Stopped  /  partial report":code==0?"Complete  /  "+active.Findings.Count+" artifacts":"Review needed  /  see report";
            } catch(Exception ex){state.Text="Could not complete";LogLine(ex.Message);}
            finally {
                last=active==null?"":active.Root;active=null;
                inputs.Enabled=true;stop.Enabled=false;RefreshSelection();
                folder.Enabled=Directory.Exists(last);report.Enabled=folder.Enabled && File.Exists(Path.Combine(last,"report.html"));
                bar.Style=ProgressBarStyle.Blocks;bar.Value=0;start.Enabled=true;
            }
        }
    }
}
