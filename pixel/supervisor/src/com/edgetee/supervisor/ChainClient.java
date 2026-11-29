package com.edgetee.supervisor;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/**
 * Reads the group's policy from the AppRegistry contract.
 *
 * HONEST LIMITATION, and it is the whole of M3: this is a plain eth_call to an RPC
 * endpoint. The device believes whatever that endpoint says. A lying RPC can authorise
 * any app hash or name any policy module. That is NOT the trustless property the design
 * is aiming at — it is an HTTP call with good branding.
 *
 * Helios replaces exactly this class: same three values out, but derived from Ethereum
 * consensus verified on-device against a checkpoint inside the measured image, so no
 * server is trusted. The interface is deliberately narrow so that swap is contained.
 */
final class ChainClient {

    /** cast sig "policy(bytes32)" */
    static final String SELECTOR = "115f746c";
    static final long CHAIN_ID = 11155111L;

    final String rpc;
    final String contract;

    ChainClient(String rpc, String contract) {
        this.rpc = rpc;
        this.contract = contract;
    }

    static final class Policy {
        final boolean allowed;
        final String moduleId;
        final long epoch;
        Policy(boolean a, String m, long e) { allowed = a; moduleId = m; epoch = e; }
    }

    Policy policy(String appHashHex) throws Exception {
        String chainHex = result("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}");
        if (Long.parseLong(chainHex, 16) != CHAIN_ID)
            throw new SecurityException("RPC is not Ethereum L1 Sepolia: chain ID 0x" + chainHex);
        String data = "0x" + SELECTOR + appHashHex.toLowerCase();
        String body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_call\",\"params\":[{"
                + "\"to\":\"" + contract + "\",\"data\":\"" + data + "\"},\"latest\"]}";

        String hex = result(body);
        if (hex.length() != 192)
            throw new IllegalStateException("unexpected policy() return length: " + hex.length());

        boolean allowed = hex.charAt(63) == '1';
        String moduleId = hex.substring(64, 128).toLowerCase();
        long epoch = Long.parseLong(hex.substring(128, 192).replaceFirst("^0+(?=.)", ""), 16);
        return new Policy(allowed, moduleId, epoch);
    }

    private String result(String body) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(rpc).openConnection();
        c.setRequestMethod("POST");
        c.setRequestProperty("Content-Type", "application/json");
        c.setConnectTimeout(8000);
        c.setReadTimeout(8000);
        c.setDoOutput(true);
        try (OutputStream o = c.getOutputStream()) {
            o.write(body.getBytes(StandardCharsets.UTF_8));
        }
        String resp;
        try (InputStream in = c.getInputStream()) {
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            for (int n; (n = in.read(buf)) > 0; ) b.write(buf, 0, n);
            resp = b.toString("UTF-8");
        }

        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"result\"\\s*:\\s*\"0x([0-9a-fA-F]+)\"").matcher(resp);
        if (!m.find()) throw new IllegalStateException("no result from " + rpc + ": " + resp);
        return m.group(1);
    }
}
