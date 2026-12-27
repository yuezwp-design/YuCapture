
package com.yuez.yucapture;
import android.content.*;
import android.database.*;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import java.io.*;
/** Minimal FileProvider for sharing exported files from cache/share. */
public final class ShareProvider extends ContentProvider {
    public static Uri uriFor(Context c,String authority,File f){
        return new Uri.Builder().scheme("content").authority(authority)
                .appendPath(f.getName()).build();
    }
    File fileFor(Uri uri){
        String name=uri.getLastPathSegment();
        if(name==null||name.isEmpty()||name.contains("/")||name.contains("\\")
                ||name.contains(".."))return null;
        try{
            File dir=new File(getContext().getCacheDir(),"share");
            File f=new File(dir,name);
            // Canonical containment: a symlink planted in share/ must
            // not let openFile read outside the share directory.
            String dirPath=dir.getCanonicalPath();
            if(!f.getCanonicalPath().startsWith(dirPath+File.separator))
                return null;
            return f;
        }catch(Exception e){return null;}
    }
    @Override public boolean onCreate(){return true;}
    @Override public ParcelFileDescriptor openFile(Uri uri,String mode) throws FileNotFoundException{
        File f=fileFor(uri);
        if(f==null||!f.isFile())throw new FileNotFoundException();
        return ParcelFileDescriptor.open(f,ParcelFileDescriptor.MODE_READ_ONLY);
    }
    @Override public Cursor query(Uri uri,String[] proj,String sel,String[] args,String sort){
        MatrixCursor c=new MatrixCursor(new String[]{"_display_name","_size"});
        File f=fileFor(uri);
        if(f!=null&&f.isFile())c.addRow(new Object[]{f.getName(),f.length()});
        return c;
    }
    @Override public String getType(Uri uri){
        String n=uri.getLastPathSegment();
        if(n!=null)n=n.toLowerCase(java.util.Locale.ROOT);
        if(n!=null&&n.endsWith(".har"))return "application/json";
        if(n!=null&&(n.endsWith(".crt")||n.endsWith(".pem")||n.endsWith(".cer")))return "application/x-x509-ca-cert";
        return "application/octet-stream";
    }
    @Override public Uri insert(Uri uri,ContentValues v){throw new UnsupportedOperationException();}
    @Override public int delete(Uri uri,String s,String[] a){throw new UnsupportedOperationException();}
    @Override public int update(Uri uri,ContentValues v,String s,String[] a){throw new UnsupportedOperationException();}
}
