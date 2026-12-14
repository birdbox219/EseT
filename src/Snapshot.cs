using System;
using System.Management;
using System.IO;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace EseTriage {
    // An explicit opt-in on live hosts only. Delete exactly the snapshot we created.
    internal sealed class Snapshot:IDisposable {
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool DefineDosDevice(uint flags,string letter,string target);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern uint QueryDosDevice(string letter,StringBuilder path,int length);
        public string Id;
        string letter,target;
        ManagementObject shadow;
        public string Open(string path) {
            if(!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
                throw new InvalidOperationException("Live VSS requires an elevated process. Reopen as administrator or select an offline copy.");
            string root=Path.GetPathRoot(path);
            if(new DriveInfo(root).DriveType!=DriveType.Fixed) throw new IOException("VSS requires a supported local fixed volume.");
            using(var provider=new ManagementClass("Win32_ShadowCopy"))
            using(var args=provider.GetMethodParameters("Create")) {
                args["Volume"]=root;args["Context"]="ClientAccessible";
                using(var result=provider.InvokeMethod("Create",args,null)) {
                    if(Convert.ToUInt32(result["ReturnValue"])!=0) throw new IOException("VSS creation failed, code "+result["ReturnValue"]+". Use a mounted snapshot instead.");
                    Id=(string)result["ShadowID"];
                }
            }
            shadow=new ManagementObject("Win32_ShadowCopy.ID='"+Id+"'");
            shadow.Get();
            string device=(string)shadow["DeviceObject"];
            const string prefix=@"\\?\GLOBALROOT";
            if(!device.StartsWith(prefix+@"\Device\HarddiskVolumeShadowCopy",StringComparison.OrdinalIgnoreCase)) throw new IOException("Unexpected VSS device.");
            target=device.Substring(prefix.Length);
            for(char c='Z';c>='D';c--) {
                string drive=c+":";
                if(QueryDosDevice(drive,new StringBuilder(4096),4096)!=0 || Marshal.GetLastWin32Error()!=2)continue;
                if(!DefineDosDevice(9,drive,target))throw new Win32Exception(Marshal.GetLastWin32Error());
                letter=drive; break;
            }
            if(letter==null) throw new IOException("No available temporary drive letter.");
            string mapped=letter+path.Substring(2);
            if(!Directory.Exists(mapped)&&!File.Exists(mapped))throw new IOException("Input unavailable in snapshot.");
            return mapped;
        }
        public void Dispose() {
            bool failed=letter!=null && !DefineDosDevice(15,letter,target);
            if(shadow!=null) {
                try { shadow.Delete(); }
                catch(Exception ex){throw new IOException("Check snapshot "+Id+" and mapping "+letter+". "+ex.Message);}
                finally { shadow.Dispose(); }
            }
            if(failed)throw new IOException("Check temporary drive mapping "+letter+" for "+Id);
        }
    }
}
