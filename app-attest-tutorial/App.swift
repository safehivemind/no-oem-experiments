import SwiftUI
import AppKit
import DeviceCheck
import CryptoKit
import IOKit

// Guestbook: signs a GitHub handle (and optionally a recipient address) with this app's App Attest key, puts the blob
// on the clipboard and opens the check-in issue form. The app signs only the two Guestbook messages, over values it
// reads itself: chip (macOS's CPU name), chipId and device = sha256(DEVICE ‖ guestbook ‖ ECID); the ECID never leaves it.
let deploymentURL = URL(string: "https://raw.githubusercontent.com/safehivemind/no-oem-experiments/main/app-attest-tutorial/contracts/deployments/base-sepolia.json")!
let issueURL = "https://github.com/safehivemind/no-oem-experiments/issues/new?template=checkin.yml&blob="

struct Failure: Error, CustomStringConvertible { let description: String }
func need(_ ok: Bool, _ what: String) throws { if !ok { throw Failure(description: what) } }
func hex(_ d: Data) -> String { "0x" + d.map { String(format: "%02x", $0) }.joined() }
func unhex(_ s: String, _ n: Int) throws -> Data {
    let t = Array(s.hasPrefix("0x") ? s.dropFirst(2) : Substring(s))
    try need(t.count == 2 * n && t.allSatisfy(\.isHexDigit), "expected \(n) hex bytes: \(s)")
    return Data(stride(from: 0, to: t.count, by: 2).map { UInt8(String(t[$0...$0 + 1]), radix: 16)! })
}
func sha(_ parts: Data...) -> Data { Data(SHA256.hash(data: parts.reduce(Data(), +))) }

/// Just enough CBOR for an App Attest attestation: maps, arrays, byte and text strings, unsigned ints.
func cbor(_ b: [UInt8], _ p: inout Int) throws -> Any {
    let major = b[p] >> 5, info = Int(b[p] & 31)
    p += 1
    var n = info
    if info >= 24 {
        try need(info <= 27, "CBOR length")
        let k = 1 << (info - 24)
        n = b[p..<p + k].reduce(0) { $0 << 8 | Int($1) }
        p += k
    }
    switch major {
    case 0: return n
    case 2, 3:
        let d = Data(b[p..<p + n]); p += n
        return major == 2 ? d : String(decoding: d, as: UTF8.self)
    case 4: return try (0..<n).map { _ in try cbor(b, &p) }
    case 5:
        var m: [String: Any] = [:]
        for _ in 0..<n { let k = try cbor(b, &p) as! String; m[k] = try cbor(b, &p) }
        return m
    default: throw Failure(description: "CBOR major type \(major)")
    }
}

func chipInfo(_ contract: Data) throws -> (chip: Data, chipId: Data, device: Data) {
    var size = 0
    sysctlbyname("machdep.cpu.brand_string", nil, &size, nil, 0)
    var brand = [CChar](repeating: 0, count: size)
    try need(sysctlbyname("machdep.cpu.brand_string", &brand, &size, nil, 0) == 0, "machdep.cpu.brand_string")
    let name = Data(String(cString: brand).utf8)
    try need(name.count <= 32, "chip name longer than 32 bytes")
    let chosen = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/chosen")
    try need(chosen != 0, "IODeviceTree:/chosen")
    func prop(_ k: String, _ n: Int) throws -> Data {
        let d = IORegistryEntryCreateCFProperty(chosen, k as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? Data
        try need(d?.count == n, k)
        return d!
    }
    return (name + Data(count: 32 - name.count), Data(try prop("chip-id", 4).reversed()),
            sha(Data("app-attest-tutorial/guestbook/device/1".utf8), contract, try prop("unique-chip-id", 8)))
}

/// The key and its enroll arguments, kept per bundle ID: a copy signed under another App ID has its own keys.
/// Apple's leaf certificate lasts 3 days and enroll checks it, so after notAfter the app makes a new key.
func enrollment() async throws -> [String: String] {
    let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent(Bundle.main.bundleIdentifier!)
    let file = dir.appendingPathComponent("enrollment.json")
    if FileManager.default.fileExists(atPath: file.path) {
        let e = try JSONSerialization.jsonObject(with: try Data(contentsOf: file)) as! [String: String]
        if Double(e["notAfter"]!)! > Date().timeIntervalSince1970 + 3600 { return e }
    }
    let service = DCAppAttestService.shared
    let key = try await service.generateKey()
    let clientData = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
    var p = 0
    let att = try cbor(Array(try await service.attestKey(key, clientDataHash: sha(clientData))), &p) as! [String: Any]
    let cert = ((att["attStmt"] as! [String: Any])["x5c"] as! [Any])[0] as! Data
    let notAfter = SecCertificateCopyNotValidAfterDate(SecCertificateCreateWithData(nil, cert as CFData)!)! as Date
    let e = ["keyId": key, "notAfter": String(notAfter.timeIntervalSince1970), "cert": cert.base64EncodedString(), "authData": (att["authData"] as! Data).base64EncodedString(), "clientData": clientData.base64EncodedString()]
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    try JSONSerialization.data(withJSONObject: e).write(to: file)
    return e
}

func checkIn(handle: String, to: String) async throws -> String {
    try need(DCAppAttestService.shared.isSupported, "App Attest is not supported here (launch the app from Finder or with open)")
    try need((1...39).contains(handle.count) && handle.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }, "not a GitHub handle")
    let d = try JSONSerialization.jsonObject(with: try await URLSession.shared.data(from: deploymentURL).0) as! [String: Any]
    let chainId = d["chainid"] as! Int, contract = try unhex(d["guestbook"] as! String, 20)
    var chain = Data(count: 24)
    chain.append(contentsOf: withUnsafeBytes(of: UInt64(chainId).bigEndian, Array.init))
    let (chip, chipId, device) = try chipInfo(contract)
    var blob: [String: String] = try await enrollment()
    let assert = { (domain: String, middle: Data) in
        try await DCAppAttestService.shared.generateAssertion(blob["keyId"]!, clientDataHash: sha(Data(domain.utf8), chain, contract, middle, chip, chipId, device)).base64EncodedString()
    }
    blob.merge(["chainid": String(chainId), "contract": hex(contract), "handle": handle, "chip": hex(chip), "chipId": hex(chipId), "device": hex(device),
                "checkin": try await assert("app-attest-tutorial/guestbook/checkin/1", Data(handle.utf8))]) { $1 }
    if !to.isEmpty { blob.merge(["to": to, "claim": try await assert("app-attest-tutorial/guestbook/claim/1", try unhex(to, 20))]) { $1 } }
    return "attest-guestbook/1:" + (try JSONSerialization.data(withJSONObject: blob, options: .sortedKeys)).base64EncodedString()
}

/// `open -n -W Guestbook.app --args --out FILE HANDLE [TO]` writes the blob, or "error: ...", to FILE and quits.
@main struct Guestbook: App {
    init() {
        let a = CommandLine.arguments
        guard a.count >= 4 && a[1] == "--out" else { return }
        Task {
            let out: String
            do { out = try await checkIn(handle: a[3], to: a.count > 4 ? a[4] : "") } catch { out = "error: \(error)" }
            try! out.write(toFile: a[2], atomically: true, encoding: .utf8)
            exit(0)
        }
    }
    var body: some Scene { WindowGroup("Guestbook") { CheckInView() } }
}

struct CheckInView: View {
    @State var handle = ""
    @State var to = ""
    @State var status = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            TextField("GitHub handle", text: $handle)
            TextField("Address for the token (optional)", text: $to)
            Button("Check in") {
                status = "Signing…"
                Task {
                    do {
                        let blob = try await checkIn(handle: handle, to: to)
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(blob, forType: .string)
                        NSWorkspace.shared.open(URL(string: issueURL + blob.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!)!)
                        status = "Copied \(blob.count) characters and opened the issue form; paste the blob if it is not filled in."
                    } catch { status = "\(error)" }
                }
            }
            Text(status).textSelection(.enabled)
        }.padding().frame(width: 420)
    }
}
