package com.edgetee.supervisor;
import android.content.Context;
public final class LightClientBridge {
  static { System.load("/data/local/tmp/libno_oem_light_client.so"); }
  private static native String finalizedJson();
  private static native String policyJson(String appHash);
  private static native String initialize(Context ctx);
  public static void main(String[] args) throws Exception {
    android.os.Looper.prepare();
    Class<?> threadClass = Class.forName("android.app.ActivityThread");
    java.lang.reflect.Method systemMain = threadClass.getDeclaredMethod("systemMain");
    systemMain.setAccessible(true);
    Object thread = systemMain.invoke(null);
    java.lang.reflect.Method systemContext = threadClass.getDeclaredMethod("getSystemContext");
    systemContext.setAccessible(true);
    String status = initialize((Context) systemContext.invoke(thread));
    if (!"ok".equals(status)) throw new IllegalStateException(status);
    System.out.println(args.length == 0 ? finalizedJson() : policyJson(args[0]));
  }
}
