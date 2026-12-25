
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
        if(name==null||name.contains("/")||name.contains(".."))return null;
        return new File(new File(getContext().getCacheDir(),"share"),name);
    }
    @Override public boolean onCreate(){return true;}
    @Override public ParcelFileDescriptor openFile(Uri uri,String mode) throws FileNotFoundException{
        File f=fileFor(uri);
        if(f==null||!f.exists())throw new FileNotFoundException();
        return ParcelFileDescriptor.open(f,ParcelFileDescriptor.MODE_READ_ONLY);
    }
    @Override public Cursor query(Uri uri,String[] proj,String sel,String[] args,String sort){
        MatrixCursor c=new MatrixCursor(new String[]{"_display_name","_size"});
        File f=fileFor(uri);
        if(f!=null&&f.exists())c.addRow(new Object[]{f.getName(),f.length()});
        return c;
    }
    @Override public String getType(Uri uri){
        String n=uri.getLastPathSegment();
        if(n!=null&&n.endsWith(".har"))return "application/json";
        if(n!=null&&(n.endsWith(".crt")||n.endsWith(".pem")||n.endsWith(".cer")))return "application/x-x509-ca-cert";
        return "application/octet-stream";
    }
    @Override public Uri insert(Uri uri,ContentValues v){throw new UnsupportedOperationException();}
    @Override public int delete(Uri uri,String s,String[] a){throw new UnsupportedOperationException();}
    @Override public int update(Uri uri,ContentValues v,String s,String[] a){throw new UnsupportedOperationException();}
}
