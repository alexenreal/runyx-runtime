package org.runyx.host;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

public class MainActivity extends Activity {
    private static final String TAG = "RunyxHost";
    private TextView view;
    private final StringBuilder report = new StringBuilder();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        view = new TextView(this);
        view.setTextSize(11);
        view.setPadding(24, 24, 24, 24);
        ScrollView sv = new ScrollView(this);
        sv.addView(view);
        setContentView(sv);
        view.setText("running...\n");
        new Thread(this::runAll, "runyx-host").start();
    }

    private void log(String s) {
        Log.i(TAG, s);
        report.append(s).append('\n');
        runOnUiThread(() -> view.setText(report.toString()));
    }

    private File copyAsset(String name, File dst) throws Exception {
        if (dst.exists() && dst.length() > 0) return dst;
        try (InputStream in = getAssets().open(name);
             OutputStream out = new FileOutputStream(dst)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        }
        return dst;
    }

    private String run(File bin, Map<String, String> env, String... args) {
        List<String> cmd = new ArrayList<>();
        cmd.add(bin.getAbsolutePath());
        for (String a : args) cmd.add(a);
        StringBuilder out = new StringBuilder();
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            pb.environment().putAll(env);
            Process p = pb.start();
            try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                    out.append(line).append('\n');
                    Log.i(TAG, "> " + line);
                }
            }
            int rc = p.waitFor();
            out.append("[exit ").append(rc).append("]\n");
        } catch (Throwable t) {
            out.append("[spawn error: ").append(t).append("]\n");
        }
        return out.toString();
    }

    private void runAll() {
        try {
            File nativeDir = new File(getApplicationInfo().nativeLibraryDir);
            File bin = new File(nativeDir, "librunyx.so");
            log("app uid=" + android.os.Process.myUid()
                    + " nativeDir=" + nativeDir + " runyx=" + bin.exists());
            String status = readFile("/proc/self/status");
            StringBuilder sec = new StringBuilder();
            for (String line : status.split("\n")) {
                if (line.startsWith("Seccomp") || line.startsWith("Uid:") || line.startsWith("NoNewPrivs")) {
                    sec.append(line.trim()).append(" | ");
                }
            }
            log("selinux=" + readFile("/proc/self/attr/current") + " " + sec);
            if (!bin.exists()) {
                log("runyx native bin missing");
                return;
            }
            File home = new File(getFilesDir(), "runyx-home");
            File rootfs = new File(home, "rootfs");
            rootfs.mkdirs();
            File tgz = copyAsset("alpine.tgz", new File(getFilesDir(), "alpine.tgz"));
            File outFile = new File(getFilesDir(), "report.txt");

            Map<String, String> env = new java.util.HashMap<>();
            env.put("RUNYX_HOME", home.getAbsolutePath());
            env.put("HOME", getFilesDir().getAbsolutePath());
            env.put("PATH", "/system/bin:/system/xbin");
            env.put("TERM", "xterm-256color");

            log("== version\n" + run(bin, env, "version"));
            log("== doctor\n" + run(bin, env, "doctor"));
            File alpine = new File(rootfs, "alpine");
            if (new File(alpine, "bin/busybox").exists()) {
                log("== import (already present at " + alpine + ")");
            } else {
                log("== import\n" + run(bin, env, "import", tgz.getAbsolutePath(), "alpine"));
            }
            log("== run echo\n" + run(bin, env, "run", "alpine", "--", "/bin/echo", "APP-ECHO-OK"));
            log("== run id\n" + run(bin, env, "run", "alpine", "--", "/bin/sh", "-c", "id; cat /etc/alpine-release"));
            log("== run json\n" + run(bin, env, "run", "alpine", "--", "/bin/sh", "-c", "echo shell-ok"));
            log("== apk version\n" + run(bin, env, "run", "alpine", "--", "/sbin/apk", "--version"));
            log("== apk add htop\n" + run(bin, env, "run", "alpine", "--", "/sbin/apk", "add", "--no-cache", "htop"));
            log("== htop version\n" + run(bin, env, "run", "alpine", "--", "/usr/bin/htop", "--version"));

            try (FileOutputStream f = new FileOutputStream(outFile)) {
                f.write(report.toString().getBytes(StandardCharsets.UTF_8));
            }
            log("DONE report=" + outFile.getAbsolutePath());
        } catch (Throwable t) {
            log("FATAL " + Log.getStackTraceString(t));
        }
    }

    private static String readFile(String p) {
        try (InputStream in = new FileInputStream(p)) {
            byte[] b = new byte[8192];
            int n = in.read(b);
            return n > 0 ? new String(b, 0, n, StandardCharsets.UTF_8).trim() : "";
        } catch (Throwable t) {
            return "?" + t;
        }
    }
}
