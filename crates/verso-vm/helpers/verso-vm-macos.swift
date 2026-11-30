// Minimal macOS Apple Virtualization.framework MicroVM helper (`verso-vm-macos`).
//
// Security properties:
// - Dedicated helper process holding `com.apple.security.virtualization` so the main
//   `verso` binary never carries virtualization entitlements.
// - Zero `VZVirtioNetworkDeviceConfiguration` (hardware-enforced air-gap).
// - Guest-initiated `VZVirtioSocketListener` on port 5000 (control/workspace) and
//   optional port 5001 (egress relay, ONLY registered when `--egress-sock` is passed).
// - Strongly retains socket delegates & `VZVirtioSocketConnection` handles across
//   background relay threads (off the VM dispatch queue).
// - Parent-liveness pipe watcher on STDIN (fd 0): if parent `verso` exits or receives
//   SIGKILL, the helper immediately stops the VM and terminates (zero orphan VMs).

import Darwin
import Foundation
import Virtualization

struct Config {
    var kernel: String = ""
    var initrd: String? = nil
    var rootfs: String? = nil
    var controlSock: String = ""
    var egressSock: String? = nil
    var memMib: UInt64 = 256
    var vcpus: Int = 2
    var bootArgs: String = "console=hvc0 rdinit=/init quiet loglevel=3 panic=-1"
}

func parseArgs() -> Config {
    var cfg = Config()
    let args = CommandLine.arguments
    var i = 1
    while i < args.count {
        let a = args[i]
        func nextVal() -> String {
            guard i + 1 < args.count else {
                fputs("missing value for \(a)\n", stderr)
                exit(2)
            }
            i += 1
            return args[i]
        }
        switch a {
        case "--kernel": cfg.kernel = nextVal()
        case "--initrd": cfg.initrd = nextVal()
        case "--rootfs": cfg.rootfs = nextVal()
        case "--control-sock": cfg.controlSock = nextVal()
        case "--egress-sock": cfg.egressSock = nextVal()
        case "--mem-mib": cfg.memMib = min(max(UInt64(nextVal()) ?? 256, 128), 65536)
        case "--vcpus": cfg.vcpus = min(max(Int(nextVal()) ?? 2, 1), 64)
        case "--boot-args": cfg.bootArgs = nextVal()
        case "--help", "-h":
            fputs("verso-vm-macos --kernel <path> [--initrd <path>] [--rootfs <path>] --control-sock <uds> [--egress-sock <uds>] [--mem-mib N] [--vcpus N]\n", stdout)
            exit(0)
        default:
            fputs("unknown argument: \(a)\n", stderr)
            exit(2)
        }
        i += 1
    }
    if cfg.kernel.isEmpty || cfg.controlSock.isEmpty {
        fputs("verso-vm-macos requires --kernel and --control-sock\n", stderr)
        exit(2)
    }
    return cfg
}

func connectUnixSocket(path: String) -> Int32 {
    let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    if fd < 0 { return -1 }
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = Array(path.utf8)
    let maxLen = MemoryLayout.size(ofValue: addr.sun_path) - 1
    if pathBytes.count > maxLen {
        Darwin.close(fd)
        return -1
    }
    withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
        ptr.withMemoryRebound(to: UInt8.self, capacity: maxLen + 1) { dst in
            for idx in 0..<pathBytes.count {
                dst[idx] = pathBytes[idx]
            }
            dst[pathBytes.count] = 0
        }
    }
    let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
    let rc = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
            Darwin.connect(fd, sa, addrLen)
        }
    }
    if rc != 0 {
        Darwin.close(fd)
        return -1
    }
    return fd
}

func pumpFd(from srcFd: Int32, to dstFd: Int32) {
    var buf = [UInt8](repeating: 0, count: 64 * 1024)
    while true {
        let n = Darwin.read(srcFd, &buf, buf.count)
        if n <= 0 {
            if n < 0 && errno == EINTR { continue }
            break
        }
        var written = 0
        while written < n {
            let w = buf.withUnsafeBytes { raw in
                Darwin.write(dstFd, raw.baseAddress!.advanced(by: written), n - written)
            }
            if w <= 0 {
                if w < 0 && errno == EINTR { continue }
                return
            }
            written += w
        }
    }
}

func setSocketTimeouts(fd: Int32, seconds: Int) {
    if seconds <= 0 { return }
    var tv = timeval(tv_sec: seconds, tv_usec: 0)
    _ = withUnsafePointer(to: &tv) { ptr in
        Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, ptr, socklen_t(MemoryLayout<timeval>.size))
    }
    _ = withUnsafePointer(to: &tv) { ptr in
        Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, ptr, socklen_t(MemoryLayout<timeval>.size))
    }
}

final class SocketRelayDelegate: NSObject, VZVirtioSocketListenerDelegate {
    private let targetUdsPath: String
    private let maxConcurrent: Int
    private let socketTimeoutSecs: Int
    private let lock = NSLock()
    private var activeConnections: [ObjectIdentifier: VZVirtioSocketConnection] = [:]
    let drainGroup = DispatchGroup()

    init(targetUdsPath: String, maxConcurrent: Int, socketTimeoutSecs: Int) {
        self.targetUdsPath = targetUdsPath
        self.maxConcurrent = maxConcurrent
        self.socketTimeoutSecs = socketTimeoutSecs
        super.init()
    }

    func listener(
        _ listener: VZVirtioSocketListener,
        shouldAcceptNewConnection connection: VZVirtioSocketConnection,
        from socketDevice: VZVirtioSocketDevice
    ) -> Bool {
        let key = ObjectIdentifier(connection)
        lock.lock()
        if activeConnections.count >= maxConcurrent {
            lock.unlock()
            return false
        }
        // Strongly retain `connection` so Virtualization.framework does NOT close its FD!
        activeConnections[key] = connection
        lock.unlock()

        let udsPath = self.targetUdsPath
        let timeoutSecs = self.socketTimeoutSecs
        drainGroup.enter()

        // Use dedicated OS threads (not GCD's bounded cooperative pool) so blocked
        // socket pumps can never starve Virtualization.framework or other relays.
        Thread.detachNewThread { [weak self] in
            defer {
                connection.close()
                if let self = self {
                    self.lock.lock()
                    self.activeConnections.removeValue(forKey: key)
                    self.lock.unlock()
                    self.drainGroup.leave()
                }
            }
            let hostFd = connectUnixSocket(path: udsPath)
            if hostFd < 0 {
                return
            }
            defer { Darwin.close(hostFd) }

            let guestFd = connection.fileDescriptor
            setSocketTimeouts(fd: hostFd, seconds: timeoutSecs)
            setSocketTimeouts(fd: guestFd, seconds: timeoutSecs)

            let pairDone = DispatchSemaphore(value: 0)
            Thread.detachNewThread {
                pumpFd(from: guestFd, to: hostFd)
                Darwin.shutdown(hostFd, SHUT_WR)
                pairDone.signal()
            }

            pumpFd(from: hostFd, to: guestFd)
            Darwin.shutdown(guestFd, SHUT_WR)
            pairDone.wait()
        }
        return true
    }
}

final class VmDelegate: NSObject, VZVirtualMachineDelegate {
    private let controlDrainGroup: DispatchGroup

    init(controlDrainGroup: DispatchGroup) {
        self.controlDrainGroup = controlDrainGroup
        super.init()
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        // Give in-flight control relay pumps up to 2 s to flush final SyncOut frames
        // to the host Unix socket after the Linux guest invokes RB_POWER_OFF!
        let group = self.controlDrainGroup
        Thread.detachNewThread {
            _ = group.wait(timeout: .now() + 2.0)
            Darwin._exit(0)
        }
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        fputs("verso-vm-macos: vm stopped with error: \(error)\n", stderr)
        Darwin._exit(1)
    }
}

// Ignore SIGPIPE so closed sockets never crash the relay
Darwin.signal(SIGPIPE, SIG_IGN)

let cfg = parseArgs()

let vmConfig = VZVirtualMachineConfiguration()
vmConfig.cpuCount = min(
    max(cfg.vcpus, VZVirtualMachineConfiguration.minimumAllowedCPUCount),
    VZVirtualMachineConfiguration.maximumAllowedCPUCount
)
let requestedMem = cfg.memMib * 1024 * 1024
vmConfig.memorySize = min(
    max(requestedMem, VZVirtualMachineConfiguration.minimumAllowedMemorySize),
    VZVirtualMachineConfiguration.maximumAllowedMemorySize
)
vmConfig.platform = VZGenericPlatformConfiguration()

let bootLoader = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: cfg.kernel))
if let initrd = cfg.initrd {
    bootLoader.initialRamdiskURL = URL(fileURLWithPath: initrd)
}
bootLoader.commandLine = cfg.bootArgs
vmConfig.bootLoader = bootLoader

vmConfig.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
vmConfig.socketDevices = [VZVirtioSocketDeviceConfiguration()]
// Hardware-enforced air-gap: ZERO networkDevices!
vmConfig.networkDevices = []

if let rootfs = cfg.rootfs {
    do {
        let attachment = try VZDiskImageStorageDeviceAttachment(
            url: URL(fileURLWithPath: rootfs),
            readOnly: true
        )
        vmConfig.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: attachment)]
    } catch {
        fputs("verso-vm-macos: failed to attach rootfs: \(error)\n", stderr)
        exit(1)
    }
}

// Drain serial console into a pipe so boot never blocks and diagnostics reach stderr
let serialPipe = Pipe()
let serialAttachment = VZFileHandleSerialPortAttachment(
    fileHandleForReading: nil,
    fileHandleForWriting: serialPipe.fileHandleForWriting
)
let serialPort = VZVirtioConsoleDeviceSerialPortConfiguration()
serialPort.attachment = serialAttachment
vmConfig.serialPorts = [serialPort]

DispatchQueue.global(qos: .utility).async {
    let fh = serialPipe.fileHandleForReading
    var totalLogged = 0
    let maxLog = 32 * 1024
    while true {
        let data = fh.availableData
        if data.isEmpty { break }
        if totalLogged < maxLog {
            let take = min(data.count, maxLog - totalLogged)
            data.prefix(take).withUnsafeBytes { raw in
                if let base = raw.baseAddress {
                    _ = Darwin.write(STDERR_FILENO, base, take)
                }
            }
            totalLogged += take
        }
    }
}

do {
    try vmConfig.validate()
} catch {
    fputs("verso-vm-macos: invalid VM configuration: \(error)\n", stderr)
    exit(1)
}

let vmQueue = DispatchQueue(label: "verso.vm.queue")
let vm = VZVirtualMachine(configuration: vmConfig, queue: vmQueue)

// Strongly retain listeners & delegates for process lifetime!
// Control socket relies on host-side io_timeout (0 = no per-read timeout inside relay),
// while egress relay connections enforce a 35s read/write timeout.
let controlDelegate = SocketRelayDelegate(
    targetUdsPath: cfg.controlSock,
    maxConcurrent: 4,
    socketTimeoutSecs: 0
)
let controlListener = VZVirtioSocketListener()
controlListener.delegate = controlDelegate

let vmDelegate = VmDelegate(controlDrainGroup: controlDelegate.drainGroup)
vm.delegate = vmDelegate

var egressDelegate: SocketRelayDelegate? = nil
var egressListener: VZVirtioSocketListener? = nil
if let esock = cfg.egressSock {
    let ed = SocketRelayDelegate(
        targetUdsPath: esock,
        maxConcurrent: 32,
        socketTimeoutSecs: 35
    )
    let el = VZVirtioSocketListener()
    el.delegate = ed
    egressDelegate = ed
    egressListener = el
}

// Parent-liveness watcher: if parent `verso` exits or is SIGKILL'd, STDIN hits EOF -> stop VM immediately!
Thread.detachNewThread {
    var b: UInt8 = 0
    while true {
        let n = Darwin.read(STDIN_FILENO, &b, 1)
        if n == 0 || (n < 0 && errno != EINTR) {
            vmQueue.async {
                if vm.canStop {
                    vm.stop { _ in Darwin._exit(0) }
                } else {
                    Darwin._exit(0)
                }
            }
            // Hard fallback in case vm.stop hangs
            Thread.sleep(forTimeInterval: 1.0)
            Darwin._exit(0)
        }
    }
}

vmQueue.async {
    if let sockDev = vm.socketDevices.first as? VZVirtioSocketDevice {
        sockDev.setSocketListener(controlListener, forPort: 5000)
        if let el = egressListener {
            sockDev.setSocketListener(el, forPort: 5001)
        }
    } else {
        fputs("verso-vm-macos: missing VZVirtioSocketDevice\n", stderr)
        Darwin._exit(1)
    }

    vm.start { result in
        switch result {
        case .success:
            break
        case .failure(let err):
            fputs("verso-vm-macos: vm.start failed: \(err)\n", stderr)
            Darwin._exit(1)
        }
    }
}

// Keep strong references alive & pump main RunLoop for Virtualization.framework callbacks
withExtendedLifetime((vm, vmDelegate, controlDelegate, controlListener, egressDelegate, egressListener)) {
    RunLoop.main.run()
}
