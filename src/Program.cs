using System;
using System.IO;
using System.Windows.Forms;
using System.Runtime.InteropServices;
using System.Reflection;
[assembly: AssemblyTitle("EseTriage")]
[assembly: AssemblyDescription("Forensic ESE discovery and working-copy recovery")]
[assembly: AssemblyVersion("1.2.0.0")]
[assembly: AssemblyFileVersion("1.2.0.0")]

namespace EseTriage {
    class Program {
        [DllImport("kernel32.dll")] static extern bool FreeConsole();
        public const string Help=@"EseTriage 1.2.0   |   Windows ESE examination
Double-click the EXE for the GUI. In a shell use
  EseTriage.exe scan    --source PATH --out DIRECTORY [options]
  EseTriage.exe recover --source PATH --out DIRECTORY [options]
  EseTriage.exe analyze --source PATH --out DIRECTORY [options]
  EseTriage.exe parse   --source PATH --out DIRECTORY [options]
  EseTriage.exe lossy   --source FILE --out DIRECTORY --confirm ACCEPT-DATA-LOSS
  EseTriage.exe repair  --source FILE --out DIRECTORY --confirm ACCEPT-DATA-LOSS

  --case ID       Reference for the reports
  --logs DIR      Use only this flat folder of transaction logs
  --known         Scan standard folders under a Windows volume root
  --select FILE   Select a file for recover, analyze or parse. Repeat as needed.
  --deep          Probe every file signature, including unusual extensions
  --vss           Live local volume only. Creates and removes a VSS snapshot.
                  Requires administrator rights. Do not use on evidence mounts.
  scan            Inspect headers only, without hashing or copying files
  recover         Hash, copy and perform non-lossy replay when checks pass
  analyze         Soft recovery then read clean ESE copies, also read SQLite + WAL
  parse           Read copies without ESE replay. Dirty results need review.
  lossy / repair  Single-file derivatives only. May discard data.
Exit codes  0 passed   1 invalid or fatal   2 review needed   3 stopped";
        internal static Options Parse(string[] args) {
            var o=new Options{Mode=args[0].ToLowerInvariant()};
            for(int i=1;i<args.Length;i++) {
                string flag=args[i];
                if(flag=="--known"){o.Known=true;continue;}
                if(flag=="--deep"){o.Deep=true;continue;}
                if(flag=="--vss"){o.Snapshot=true;continue;}
                if(++i>=args.Length) throw new ArgumentException("Value required for "+flag);
                switch(flag) {
                    case "--select":o.Selected[args[i]]="";break;
                    case "--source":o.Source=args[i];break;
                    case "--out":o.Output=args[i];break;
                    case "--case":o.CaseId=args[i];break;
                    case "--logs":o.Logs=args[i];break;
                    case "--confirm":o.Confirmation=args[i];break;
                    default:throw new ArgumentException("Unknown option "+flag);
                }
            }
            return o;
        }
        [STAThread] static int Main(string[] args) {
            if(args.Length==0 || args[0]=="--gui") {
                if(Path.DirectorySeparatorChar=='\\')FreeConsole();
                Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new MainWindow());return 0;
            }
            if(args[0]=="--help"||args[0]=="/?"||args[0]=="-h"){Console.WriteLine(Help);return 0;}
            try {
                var j=new Job(Parse(args),new Engine(),Console.WriteLine);
                Console.CancelKeyPress+=(s,e)=>{e.Cancel=true;j.Stop=true;};
                return j.Run();
            } catch(Exception ex) {Console.Error.WriteLine("EseTriage: "+ex.Message);return 1;}
        }
    }
}
