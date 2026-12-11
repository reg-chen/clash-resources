param([Parameter(Mandatory=$true)][string]$Executable)
$ErrorActionPreference='Stop'
# Read PE resources without loading executable code or consulting Explorer's cache.
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class ToolkitIconResources {
    private delegate bool EnumNames(IntPtr module, IntPtr type, IntPtr name, IntPtr data);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern IntPtr LoadLibraryExW(string file,IntPtr unused,uint flags);
    [DllImport("kernel32.dll",SetLastError=true)]
    private static extern bool FreeLibrary(IntPtr module);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern bool EnumResourceNamesW(IntPtr module,IntPtr type,EnumNames callback,IntPtr data);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern IntPtr FindResourceW(IntPtr module,IntPtr name,IntPtr type);
    [DllImport("kernel32.dll",SetLastError=true)]
    private static extern uint SizeofResource(IntPtr module,IntPtr resource);
    [DllImport("kernel32.dll",SetLastError=true)]
    private static extern IntPtr LoadResource(IntPtr module,IntPtr resource);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LockResource(IntPtr resource);
    public static int[] Read(string file) {
        // LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE.
        IntPtr module=LoadLibraryExW(file,IntPtr.Zero,0x22);
        if(module==IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        try {
            int[] match=null;
            EnumNames cb=(h,t,n,d)=>{
                IntPtr res=FindResourceW(h,n,t);
                if(res==IntPtr.Zero) return true;
                uint size=SizeofResource(h,res);
                if(size<6 || size>65536) return true;
                IntPtr ptr=LockResource(LoadResource(h,res));
                if(ptr==IntPtr.Zero) return true;
                byte[] b=new byte[(int)size]; Marshal.Copy(ptr,b,0,b.Length);
                int count=BitConverter.ToUInt16(b,4);
                if(BitConverter.ToUInt16(b,0)!=0 || BitConverter.ToUInt16(b,2)!=1 || count!=7 || b.Length<6+14*count) return true;
                var dims=new SortedSet<int>();
                for(int i=0;i<count;i++){
                    int p=6+14*i,w=b[p]==0?256:b[p],height=b[p+1]==0?256:b[p+1];
                    if(w!=height || BitConverter.ToUInt16(b,p+6)!=32) return true;
                    uint expected=BitConverter.ToUInt32(b,p+8);
                    IntPtr icon=FindResourceW(h,new IntPtr(BitConverter.ToUInt16(b,p+12)),new IntPtr(3));
                    if(icon==IntPtr.Zero || expected==0 || SizeofResource(h,icon)!=expected) return true;
                    dims.Add(w);
                }
                if(dims.SetEquals(new[]{16,24,32,48,64,128,256})){
                    match=new int[dims.Count];dims.CopyTo(match);
                }
                return true;
            };
            EnumResourceNamesW(module,new IntPtr(14),cb,IntPtr.Zero);
            GC.KeepAlive(cb);
            if(match==null) throw new InvalidOperationException("Expected seven-frame RT_GROUP_ICON/RT_ICON resources not found");
            return match;
        } finally { FreeLibrary(module); }
    }
}
'@
$sizes=[ToolkitIconResources]::Read((Resolve-Path -LiteralPath $Executable).Path)
"Embedded PE icon: $($sizes -join ', ') px (32-bit)" | Tee-Object -FilePath target/audit/icon.txt
