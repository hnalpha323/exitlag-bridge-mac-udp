import SwiftUI

struct LatencySeries: Decodable, Sendable {
    let checks: Int
    let failed: Int
    let latency_ms: Double?
    let jitter_ms: Double?
}

struct LatencyStatus: Decodable, Sendable {
    let state: String
    let direct: LatencySeries?
    let relay: LatencySeries?
}

struct LatencyView: View {
    let latency: LatencyStatus?
    @Binding var enabled: Bool
    private func ms(_ value: Double?) -> String { value.map { String(format: "%.0f ms", $0) } ?? "–" }
    private func failed(_ series: LatencySeries?) -> String {
        guard let series, series.checks > 0 else { return "–" }
        return "\(series.failed) of \(series.checks)"
    }
    private var change: Double? {
        guard let direct = latency?.direct?.latency_ms, let relay = latency?.relay?.latency_ms else { return nil }
        return relay - direct
    }
    private var note: String {
        switch latency?.state {
        case "measuring":
            guard let change else { return "Collecting the first results…" }
            if abs(change) < 1 { return "ExitLag makes no measurable difference right now." }
            return String(format: "ExitLag is %.0f ms %@ right now.", abs(change), change < 0 ? "faster" : "slower")
        case "not_routed": return "This session is not routed through ExitLag, so only the direct path is measured."
        default: return "Waiting for a new Remote Desktop connection."
        }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Toggle("Measure Remote Desktop latency", isOn: $enabled)
            if enabled {
                if latency?.direct != nil {
                    Grid(alignment: .trailing, horizontalSpacing: 24, verticalSpacing: 4) {
                        GridRow { Text(""); Text("Direct"); Text("ExitLag") }.foregroundStyle(.secondary)
                        GridRow {
                            Text("Latency").gridColumnAlignment(.leading)
                            Text(ms(latency?.direct?.latency_ms)); Text(ms(latency?.relay?.latency_ms)).bold()
                        }
                        GridRow { Text("Jitter"); Text(ms(latency?.direct?.jitter_ms)); Text(ms(latency?.relay?.jitter_ms)) }
                        GridRow { Text("Failed checks"); Text(failed(latency?.direct)); Text(failed(latency?.relay)) }
                    }.monospacedDigit()
                }
                Text(note).fixedSize(horizontal: false, vertical: true)
            }
            Text("Opens short extra connections to your server every 15 seconds, without signing in. Measures TCP, not UDP.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}
