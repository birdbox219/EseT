// Disposable, synthetic ESE fixture for the Windows integration test.
// Launch in a separate process. Exit without JetTerm to force native dirty shutdown.
using System;
using System.Runtime.InteropServices;
using System.IO;
class Native {
    const string Lib="esent.dll";
    [DllImport(Lib,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int JetSetSystemParameterW(ref IntPtr i,IntPtr s,uint id,IntPtr n,string text);
    [DllImport(Lib,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int JetCreateInstanceW(out IntPtr i,string name);
    [DllImport(Lib)] static extern int JetInit(ref IntPtr i);
    [DllImport(Lib,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int JetBeginSessionW(IntPtr i,out IntPtr s,string u,string p);
    [DllImport(Lib,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int JetCreateDatabaseW(IntPtr s,string name,string connect,out uint id,uint flags);
    [DllImport(Lib,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int JetCreateTableW(IntPtr s,uint id,string name,uint pages,uint density,out IntPtr table);
    [DllImport(Lib)] static extern int JetBeginTransaction(IntPtr s);
    [DllImport(Lib)] static extern int JetCommitTransaction(IntPtr s,uint flags);
    [DllImport(Lib)] static extern int JetPrepareUpdate(IntPtr s, IntPtr t, uint prep);
    [DllImport(Lib)] static extern int JetUpdate(IntPtr s,IntPtr t,IntPtr mark,uint size,IntPtr actual);
    [DllImport(Lib,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int JetAttachDatabaseW(IntPtr s,string path,uint flags);
    [DllImport(Lib,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int JetOpenDatabaseW(IntPtr s,string path,string connect,out uint id,uint flags);
    [DllImport(Lib,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int JetOpenTableW(IntPtr s,uint id,string name,IntPtr data,uint count,uint flags,out IntPtr t);
    [DllImport(Lib)] static extern int JetMove(IntPtr s,IntPtr t,int rows,uint flags);
    [DllImport(Lib)] static extern int JetTerm(IntPtr i);
    [StructLayout(LayoutKind.Sequential)]
    struct Column {
        public uint size,id,type;
        public ushort country,lang,cp,collate;
        public uint max,flags;
    }
    [DllImport(Lib,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int JetAddColumnW(IntPtr s,IntPtr t,string name,ref Column def,IntPtr data,uint size,out uint col);
    [DllImport(Lib)] static extern int JetSetColumn(IntPtr s,IntPtr t,uint col,byte[] data,uint size,uint flags,IntPtr info);
    static void Check(int code,[System.Runtime.CompilerServices.CallerMemberName]string method="",[System.Runtime.CompilerServices.CallerLineNumber]int line=0) {
        if(code<0) throw new Exception(method+" line "+line+" JET error "+code);
    }
    static void Main(string[] args) {
        string dir=Path.GetFullPath(args[0])+"\\",path=dir+"Test.edb";
        IntPtr i=IntPtr.Zero,s,t;uint db;
        Check(JetSetSystemParameterW(ref i,IntPtr.Zero,64,(IntPtr)32768,null));
        Check(JetCreateInstanceW(out i,"EseTriageIntegration"));
        foreach(uint n in new uint[]{0,1,2})Check(JetSetSystemParameterW(ref i,IntPtr.Zero,n,IntPtr.Zero,dir));
        Check(JetSetSystemParameterW(ref i,IntPtr.Zero,3,IntPtr.Zero,"MSS"));
        Check(JetSetSystemParameterW(ref i,IntPtr.Zero,11,(IntPtr)1024,null));
        Check(JetInit(ref i));
        Check(JetBeginSessionW(i,out s,null,null));
        if(args.Length>1) {
            Check(JetAttachDatabaseW(s,path,0));
            Check(JetOpenDatabaseW(s,path,null,out db,0));
            Check(JetOpenTableW(s,db,"CommittedMarker",IntPtr.Zero,0,0,out t));
            Check(JetMove(s,t,Int32.MinValue,0));
            Console.WriteLine("Verified a committed row in the recovered database.");
            Check(JetTerm(i));return;
        }
        Check(JetCreateDatabaseW(s,path,null,out db,0));
        Check(JetBeginTransaction(s));
        Check(JetCreateTableW(s,db,"CommittedMarker",1,80,out t));
        uint col;
        var def=new Column{size=(uint)Marshal.SizeOf(typeof(Column)),type=11,max=4096};
        Check(JetAddColumnW(s,t,"MarkerBytes",ref def,IntPtr.Zero,0,out col));
        var random=new Random(107);
        var data=new byte[2048];
        for(int row=0;row<1400;row++) {
            random.NextBytes(data);
            Check(JetPrepareUpdate(s,t,0));
            Check(JetSetColumn(s,t,col,data,(uint)data.Length,0,IntPtr.Zero));
            Check(JetUpdate(s,t,IntPtr.Zero,0,IntPtr.Zero));
        }
        Check(JetCommitTransaction(s,0));
        Environment.Exit(0);
    }
}
