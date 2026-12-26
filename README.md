# SUZ VPN

Ứng dụng VPN tự quản lý cho Windows: client WPF **SUZ VPN** (`SUZ-VPN.exe`), backend **Session API + WireGuard** chạy trên VPS Linux của bạn, và **GitHub Actions chỉ làm control plane** (tùy chọn). Lưu lượng VPN luôn đi qua VPS tự quản, không bao giờ đi qua runner GitHub.

<p align="center">
  <img src="docs/screenshots/main-connected.png" alt="SUZ VPN - trạng thái đã kết nối" width="820" />
</p>

> Ảnh giao diện trên được render từ chế độ preview ngoại tuyến của `tools/SuzVpn.UiSnapshot` (dữ liệu mẫu cố định, **không** phải kết nối thật). Xem thêm [trạng thái kiểm thử](#trạng-thái-kiểm-thử).

## Mục lục

- [Trạng thái kiểm thử](#trạng-thái-kiểm-thử)
- [Tính năng](#tính-năng)
- [Kiến trúc](#kiến-trúc)
- [Bắt đầu nhanh](#bắt-đầu-nhanh)
  - [1. Backend trên VPS Linux](#1-backend-trên-vps-linux)
  - [2. GitHub Actions (control plane, tùy chọn)](#2-github-actions-control-plane-tùy-chọn)
  - [3. Client Windows](#3-client-windows)
- [Hai chế độ kết nối backend](#hai-chế-độ-kết-nối-backend)
- [Vòng đời kết nối và an toàn mạng](#vòng-đời-kết-nối-và-an-toàn-mạng)
- [Đổi IP](#đổi-ip)
- [Kill Switch và bảo toàn RDP 3389](#kill-switch-và-bảo-toàn-rdp-3389)
- [Bảo mật](#bảo-mật)
- [Cấu hình](#cấu-hình)
- [API backend](#api-backend)
- [Cấu trúc kho mã](#cấu-trúc-kho-mã)
- [Xây dựng, kiểm thử và phát hành](#xây-dựng-kiểm-thử-và-phát-hành)
- [Giới hạn đã biết](#giới-hạn-đã-biết)
- [Xử lý sự cố](#xử-lý-sự-cố)
- [Luân chuyển token](#luân-chuyển-token)

## Trạng thái kiểm thử

Được kiểm chứng tự động trong kho mã này:

| Hạng mục | Kết quả |
| --- | --- |
| `SuzVpn.Core` (cấu hình, ghép nối WireGuard, planner định tuyến, redaction, API/GitHub/provisioning với HTTP handler giả) | **62/62 test pass** |
| `SuzVpn.Backend` (ASP.NET Core `WebApplicationFactory`, xác thực bearer, vòng đời phiên, `InMemoryWireGuardDriver`, giới hạn TTL/phiên, revoke idempotent, ẩn preshared key) | **41/41 test pass** |
| Build WPF client + công cụ snapshot, render 8 ảnh giao diện | Thành công |
| `scripts/build.ps1` | Tạo `SUZ-VPN-1.0.0-win-x64.zip`, `SUZ-VPN-1.0.0-win-arm64.zip`, `suz-vpn-backend-1.0.0-linux-x64.tar.gz`, `SHA256SUMS.txt` |

**Chưa được chạy thực tế (live) trong môi trường tạo mã nguồn** — cần bạn kiểm chứng trên máy/VPS thật trước khi dùng production:

- Tunnel WireGuard thật trên Windows (cần cài WireGuard for Windows và chạy bằng quyền Administrator).
- Thao tác thật lên bảng định tuyến, Windows Firewall (`New-NetRoute`, `New-NetFirewallRule`, `Set-NetFirewallProfile`) và luồng RDP 3389 qua NIC vật lý.
- Cài đặt backend trên VPS thật, `wg-quick`, `wg set`, bảng `nftables inet suz_vpn` và SNAT theo từng exit IP.
- Dispatch `vpn-session.yml` thật trên GitHub Actions (workflow đã viết và rà soát nhưng chưa chạy thật trong quá trình dựng dự án).
- Luồng hết hạn phiên 6 giờ, tự khôi phục tunnel sau lỗi, và Đổi IP với ≥ 2 IP thoát thật.

Hãy chuẩn bị đường truy cập dự phòng (out-of-band: IPMI, console nhà cung cấp, mạng khác) trước khi thử lần đầu trên máy đang dùng RDP.

## Tính năng

- Giao diện WPF Fluent dark, bảng màu xanh dương/cyan, tên ứng dụng **SUZ VPN**.
- **Khởi tạo vốn**: tạo phiên WireGuard mới (Session ID duy nhất, tối đa 6 giờ) trên backend tự quản. Đây là "phiên làm việc VPN", không phải giao dịch tiền tệ.
- **Kết nối / Ngắt kết nối**: thật sự cài tunnel bằng WireGuard for Windows chính thức, xác minh handshake và IP công khai thực tế trước khi báo đã kết nối.
- **Đổi IP**: tạo phiên mới với IP thoát khác trước khi tháo tunnel cũ, xác minh IP công khai thực tế đã đổi, rollback nếu thất bại.
- **Kill Switch**: đặt Windows Firewall `ActiveStore` về `DefaultOutboundAction = Block` kèm quy tắc Allow tối thiểu; chỉ bật sau khi tunnel và IP công khai được xác minh; không tồn tại qua reboot. Đây là default-block, **không phải WFP kill switch tuyệt đối** (xem [giới hạn](#kill-switch-và-bảo-toàn-rdp-3389)).
- **Bảo toàn RDP 3389**: tuyến `/32` riêng qua NIC vật lý cho peer RDP, endpoint và IP quản trị bổ sung.
- Bộ đếm ngược 6 giờ theo đồng hồ máy chủ (bù lệch giờ), tốc độ tải lên/xuống thật từ `wg show transfer`, ping thật, thời gian sống còn lại.
- Nhật ký hoạt động trong giao diện, thông báo lỗi snackbar, màn hình Cài đặt, hộp thoại xác nhận.
- Token chỉ lưu trong **Windows Credential Manager**; không hard-code, không ghi log, không nằm trong `client.json`.
- Tự khôi phục tunnel (tối đa 3 lần) và tự dọn dẹp khi hết hạn phiên hoặc lần chạy trước bị crash.
- Quy trình GitHub Actions (`workflow_dispatch`) cho việc tạo phiên qua control plane.

## Kiến trúc

```
┌───────────────────────── Windows (máy người dùng) ─────────────────────────┐
│  SUZ-VPN.exe (WPF, Administrator)                                          │
│   MainViewModel → SessionProvisioningService                               │
│        ├─ SessionApiClient (HTTPS + Bearer API token)                      │
│        └─ GitHubActionsClient (HTTPS + GitHub PAT, chỉ ở chế độ github)    │
│   WireGuard for Windows: wireguard.exe / wg.exe → service WireGuardTunnel$ │
│   WindowsRoutingManager (tuyến /32) · WindowsKillSwitchManager (Firewall)  │
│   %ProgramData%\SUZ VPN\client.json · logs · backup\vpn-state.json         │
└───────────────┬────────────────────────────────────────────┬───────────────┘
                │ HTTPS (Bearer)                             │ WireGuard UDP 51820
                ▼                                            ▼
  GitHub Actions (control plane, tùy chọn)         VPS Linux tự quản (data plane)
  .github/workflows/vpn-session.yml                wg0 + nftables (SNAT theo exit IP)
  workflow_dispatch ──gọi API bằng repo secrets──► Session API (127.0.0.1:8787 sau Caddy HTTPS)
```

- **Data plane**: VPS Linux của bạn. Mọi gói tin VPN đi qua WireGuard tới VPS và ra Internet qua IP thoát của phiên.
- **Control plane**: GitHub Actions chỉ gọi API backend để tạo/thu hồi phiên; runner không giữ khóa riêng tư của client và không chuyển tiếp lưu lượng VPN.
- **Backend**: ASP.NET Core 8 minimal API, state JSON ghi nguyên tử tại `/var/lib/suz-vpn/state.json`, xác thực bearer token (so sánh hằng thời gian trên SHA-256), dịch vụ nền dọn phiên hết hạn và khôi phục peer khi khởi động.
- **Driver WireGuard trên backend**: `wg set` + `ip route` + bảng `nftables` riêng `inet suz_vpn` (không dùng `wg-quick` cho từng peer). `InMemoryWireGuardDriver` chỉ được phép trong môi trường `Testing` hoặc khi đặt `SUZ_ALLOW_TEST_DRIVER=1`.

## Bắt đầu nhanh

Yêu cầu chung: .NET 8 SDK (chỉ để build), một VPS Linux x64 (Debian 12 / Ubuntu 22.04+) có IPv4 công khai, và một máy Windows 10/11 x64 hoặc Windows 11 ARM64.

### 1. Backend trên VPS Linux

Tải artifact backend từ trang Release (hoặc tự build — xem [Xây dựng](#xây-dựng-kiểm-thử-và-phát-hành)), sau đó trên VPS:

```bash
mkdir suz-vpn-backend && tar -xzf suz-vpn-backend-1.0.0-linux-x64.tar.gz -C suz-vpn-backend
cd suz-vpn-backend
sudo SUZ_ENDPOINT=vpn.example.com:51820 \
     SUZ_EXIT_IPS=203.0.113.10,203.0.113.20 \
     bash install.sh
```

Installer (`backend/deploy/install.sh`) sẽ:

- Cài `wireguard-tools`, `nftables`, `iproute2`, `curl`, `openssl`, `ca-certificates`.
- Bật IPv4 forwarding (`/etc/sysctl.d/99-suz-vpn.conf`), không reboot VPS.
- Cấu hình địa chỉ `/32` phụ cho các IP thoát bổ sung (dịch vụ `suz-vpn-exit-ips.service`) — **các IP này phải được nhà cung cấp VPS thực sự route tới máy**.
- Tạo `/etc/wireguard/wg0.conf` (nếu chưa có) với khóa riêng tư sinh cục bộ, cổng nghe lấy từ `SUZ_ENDPOINT`.
- Cài binary `/opt/suz-vpn/backend/suz-vpn-backend`, tạo `/etc/suz-vpn/backend.env` (chủ `root`, mode `0600`, token sinh ngẫu nhiên bằng `openssl rand -hex 32` và **không in ra màn hình**).
- Cài unit `suz-vpn-api.service`, chờ `/healthz` trên loopback, và mở ufw (nếu ufw đang bật) cho UDP 51820, forwarding `wg0 <-> WAN`, TCP 443.

Biến môi trường tùy chọn khi cài: `SUZ_WAN_INTERFACE` (mặc định tự dò từ default route), `WG_INTERFACE` (mặc định `wg0`), `SUZ_API_TOKEN` (mặc định tự sinh), `SUZ_MAX_ACTIVE_SESSIONS` (mặc định 32).

Sau khi cài:

```bash
# Xem API token (chỉ root đọc được; không dán vào chat/log/commit)
sudo grep '^SUZ_API_TOKEN=' /etc/suz-vpn/backend.env

# Kiểm tra dịch vụ
systemctl status suz-vpn-api.service --no-pager
journalctl -u suz-vpn-api.service -n 50 --no-pager
curl -s http://127.0.0.1:8787/healthz
```

Mở HTTPS cho API (bắt buộc ngoài localhost): cài Caddy từ repo chính thức, dùng `backend/deploy/Caddyfile.example` (sửa `vpn.example.com`), `systemctl reload caddy`, rồi kiểm tra `curl https://vpn.example.com/healthz`. Mở các cổng trên firewall nhà cung cấp: UDP 51820 (WireGuard), TCP 443 (Caddy), TCP 22 (SSH — giữ đường quản trị riêng).

`install.sh` idempotent với phần cài dịch vụ: chạy lại không ghi đè `/etc/suz-vpn/backend.env` đã có. Khi nâng cấp backend, thay binary và `systemctl restart suz-vpn-api`.

> Cần ít nhất **hai** IPv4 trong `SUZ_EXIT_IPS` được provider route tới VPS để nút **Đổi IP** hoạt động. Với một IPv4, backend trả `409 no_alternate_exit` và client giữ nguyên tunnel hiện tại.

### 2. GitHub Actions (control plane, tùy chọn)

Chỉ dùng khi bạn muốn luồng tạo phiên đi qua GitHub Actions (`apiMode = "github"` trong client). Nếu không, chế độ `direct` gọi API VPS trực tiếp.

1. Trong repo GitHub, vào **Settings → Secrets and variables → Actions**, thêm:
   - `SUZ_API_URL`: URL HTTPS của backend, ví dụ `https://vpn.example.com` (không có dấu `/` cuối, không query string).
   - `SUZ_API_TOKEN`: đúng token trong `/etc/suz-vpn/backend.env`.
2. Đảm bảo Actions được bật cho repo.
3. Workflow `.github/workflows/vpn-session.yml` chạy khi `workflow_dispatch` với các input: `action` (`create`/`revoke`), `request_id`, `client_public_key`, `ttl_seconds`, `exclude_exit_ip`, `label`, `session_id`, `requested_by`.
4. Tạo **fine-grained PAT** cho client, chỉ cấp cho đúng repository này: **Actions: read/write** (dispatch workflow và đọc run) và **Contents: read**, **Metadata: read**.

Cách workflow bảo vệ bí mật:

- Input được truyền qua biến môi trường, không nội suy trực tiếp vào script bash.
- `SUZ_API_TOKEN` chỉ được ghi vào tệp cấu hình `curl` mode `0600` trong `$RUNNER_TEMP` và bị xóa khi bước kết thúc; không nằm trong tham số dòng lệnh.
- Response body (chứa preshared key) không bao giờ được in; log và summary chỉ chứa các trường đã kiểm tra định dạng (Session ID, status, exit IP, endpoint, hạn phiên, request ID).
- `run-name` có dạng `SUZ VPN · <action> · <request_id>` để client đối chiếu workflow run với phiên đang tạo.

### 3. Client Windows

1. Cài **WireGuard for Windows** chính thức từ <https://www.wireguard.com/install/> (đúng kiến trúc: `amd64` hoặc `arm64`). SUZ VPN không đóng gói WireGuard.
2. Tải `SUZ-VPN-1.0.0-win-x64.zip` (hoặc `win-arm64.zip`), giải nén, chạy `SUZ-VPN.exe` và chấp nhận UAC (ứng dụng yêu cầu quyền Administrator để quản lý tunnel, tuyến và firewall).
3. Mở **Cài đặt** (bánh răng ở thanh bên) và cấu hình:
   - **Chế độ**: `API trực tiếp` hoặc `GitHub Actions`.
   - **Backend URL**: URL HTTPS của backend (ví dụ `https://vpn.example.com`; HTTP chỉ chấp nhận với localhost).
   - **API token**: dán token, bấm **Lưu cài đặt** → lưu trong Windows Credential Manager với khóa `SUZVPN/api-token`.
   - Nếu chọn GitHub Actions: nhập Owner, Repository, Ref, Workflow file (`vpn-session.yml`), GitHub API base URL (`https://api.github.com`) và GitHub PAT (lưu ở `SUZVPN/github-token`).
   - Tùy chọn: thời hạn phiên (60–21600 giây), thời gian chờ GitHub, IP check URL, ping target, thư mục WireGuard, IP bảo vệ bổ sung, nhãn phiên.
4. Bấm **Khởi tạo vốn** → theo dõi trạng thái job (`Queued → In Progress → Completed`, hoặc `Failed`).
5. Bấm **Kết nối**. Client cài tunnel, chờ handshake, lấy IP công khai thực tế, đối chiếu với IP thoát của phiên, rồi bật Kill Switch (nếu được cấu hình) và chuyển sang **Đang bảo vệ**.

Khi đóng ứng dụng, tunnel và các thay đổi mạng cục bộ luôn được dọn dẹp; phiên trên backend được giữ lại và tự hết hạn (hoặc dùng **Kết thúc phiên** để thu hồi ngay).

<p align="center">
  <img src="docs/screenshots/main-ready.png" alt="SUZ VPN - phiên sẵn sàng" width="620" />
  <img src="docs/screenshots/settings.png" alt="SUZ VPN - cài đặt" width="420" />
</p>

## Hai chế độ kết nối backend

| | `direct` (API trực tiếp) | `github` (GitHub Actions) |
| --- | --- | --- |
| Ai gọi API tạo phiên | Client → backend VPS | Client dispatch `vpn-session.yml` → workflow gọi backend bằng `SUZ_API_URL`/`SUZ_API_TOKEN` |
| Token client cần | API token | API token + GitHub PAT |
| Độ trễ | Thấp | Phụ thuộc thời gian xếp hàng của runner |
| Trạng thái job hiển thị | `Completed` / `Failed` | `Queued`, `In Progress`, `Completed`, `Failed` |
| Vai trò GitHub | Không dùng | Control plane; không mang lưu lượng VPN, không giữ khóa riêng tư |

Trong cả hai chế độ, khóa riêng tư WireGuard được sinh mới trên máy Windows cho từng phiên; chỉ khóa **công khai** được gửi tới backend. Backend sinh preshared key riêng cho từng phiên và trả về qua API cùng envelope; client ghi vào `SuzVpn.conf` có ACL hạn chế và xóa khi ngắt kết nối.

## Vòng đời kết nối và an toàn mạng

Thứ tự **Kết nối**:

1. Kiểm tra phiên còn hạn, cấu hình hợp lệ, quyền Administrator và WireGuard đã cài.
2. Chụp bảng định tuyến IPv4 vật lý (`ActiveStore`).
3. Liệt kê peer RDP đang `Established` ở cổng 3389. Nếu không liệt kê được, hoặc đang ở phiên RDP mà không tìm thấy peer nào → **hủy kết nối** để tránh làm rớt RDP.
4. Phân giải endpoint VPN ra IPv4; lập kế hoạch tuyến `/32` qua NIC vật lý cho peer RDP, IP endpoint và IP quản trị bổ sung. Thiếu tuyến vật lý cho RDP/endpoint → hủy kết nối.
5. Ghi **write-ahead** `%ProgramData%\SUZ VPN\backup\vpn-state.json` (tuyến cần gỡ, cấu hình firewall gốc cần khôi phục; không chứa khóa/token).
6. Thêm các tuyến `/32` bypass qua NIC vật lý. **Không đổi default route** của hệ điều hành.
7. Ghi `SuzVpn.conf` với `AllowedIPs = 0.0.0.0/1, 128.0.0.0/1` (không dùng `0.0.0.0/0`) để tunnel phủ toàn bộ IPv4 mà không kích hoạt cơ chế chặn của WireGuard đối với route bypass. Tệp và thư mục chỉ cho `SYSTEM` và `Administrators`.
8. Chạy `wireguard.exe /installtunnelservice`, chờ handshake qua `wg show SuzVpn latest-handshakes`, rồi lấy IP công khai thực tế qua IP check URL. **Yêu cầu IP công khai thực tế trùng đúng IP thoát của phiên**; nếu không → rollback.
9. Nếu Kill Switch được bật trong cài đặt: áp dụng firewall; bật thất bại → gỡ tunnel, hoàn tác mọi thay đổi và báo lỗi (không bao giờ báo "đã kết nối" khi chưa bảo vệ).
10. Chuyển sang **Đang bảo vệ** và bắt đầu theo dõi.

**Ngắt kết nối** (giữ phiên trên backend): dừng theo dõi → gỡ tunnel service → tắt Kill Switch/khôi phục profile firewall → gỡ đúng các tuyến `/32` đã ghi → xóa `SuzVpn.conf` → xóa trạng thái write-ahead. Phiên vẫn còn hiệu lực để kết nối lại.

**Kết thúc phiên**: thực hiện dọn dẹp cục bộ như trên, sau đó gọi `DELETE /v1/sessions/{id}` để thu hồi peer trên backend (idempotent nếu đã hết hạn).

**Theo dõi và tự khôi phục** (mỗi giây khi đang kết nối):

- Tốc độ tải xuống/tải lên tính từ chênh lệch bộ đếm `wg show SuzVpn transfer` (làm mượt theo thời gian); ping đo thật mỗi ~10 giây.
- Sức khỏe tunnel = dịch vụ đang chạy + `wg show` thành công + handshake không cũ hơn 180 giây. Ba lần liên tiếp không khỏe → thử khởi động lại tunnel tối đa 3 lần; thất bại → ngắt kết nối, dọn firewall/tunnel/tuyến và thông báo (giữ phiên nếu còn hạn).
- Hết hạn phiên (theo đồng hồ máy chủ): tự động ngắt, dọn dẹp và thu hồi phiên. Không tự khởi động lại Windows.
- Khi khởi động lại ứng dụng, trạng thái write-ahead còn sót từ lần chạy trước được phát lại để khôi phục firewall và gỡ tuyến.

## Đổi IP

Điều kiện: backend có ít nhất hai IPv4 trong `SUZ_EXIT_IPS` và các IP đó thực sự được provider route tới VPS.

Luồng của nút **Đổi IP** (chỉ khả dụng khi đang kết nối):

1. Yêu cầu tạo phiên mới với `excludeExitIp = IP thoát hiện tại`. Tunnel cũ không bị chạm tới trong bước này.
   - Nếu backend không còn IP thoát thay thế, API trả `409 no_alternate_exit` → client báo lỗi và giữ nguyên tunnel cũ.
2. Tạm gỡ Kill Switch (nếu đang bật), dừng tunnel cũ nhưng giữ các tuyến bypass.
3. Thêm tuyến `/32` cho endpoint mới nếu cần, ghi `SuzVpn.conf` mới (khóa riêng tư mới), cài tunnel mới.
4. Chờ handshake, lấy IP công khai thực tế, yêu cầu **khác IP quan sát trước đó** và **trùng đúng IP thoát của phiên mới**.
5. Bật lại Kill Switch với tham số tunnel mới; sau đó thu hồi phiên cũ (best-effort) và chuyển sang Connected.

Bất kỳ bước nào ở (2)–(5) thất bại: client dừng tunnel mới, gỡ tuyến bổ sung, khôi phục tunnel cũ + Kill Switch cho tunnel cũ, thu hồi phiên mới và giữ nguyên phiên cũ. Nếu không thể khôi phục tunnel cũ, client báo rõ IP chưa đổi, dọn dẹp và để phiên cũ ở trạng thái sẵn sàng (hoặc kết thúc nếu đã hết hạn) — **không bao giờ báo thành công khi IP công khai thực tế chưa đổi**.

## Kill Switch và bảo toàn RDP 3389

Kill Switch dùng Windows Firewall ở **`PolicyStore ActiveStore`** (chỉ tồn tại trong phiên chạy hiện tại, không ghi vào policy bền vững):

- Nhóm quy tắc `SUZ VPN Kill Switch`, chiều Outbound, `Action Allow`:
  - Giao diện tunnel (`InterfaceAlias = SuzVpn`) và địa chỉ tunnel (`LocalAddress = <IP client>/32`).
  - `wireguard.exe` (đường mã hóa tới endpoint).
  - Địa chỉ IPv4 của endpoint VPN đã phân giải (chỉ IPv4).
  - Peer RDP đang hoạt động + IP quản trị bổ sung.
  - DNS của tunnel: UDP/TCP cổng 53 tới `1.1.1.1`, `1.0.0.1` (theo phiên).
  - DHCP (UDP 68 → 67) và loopback `127.0.0.0/8`.
- Trước khi bật, client chụp `Enabled`, `DefaultInboundAction`, `DefaultOutboundAction` của ba profile Domain/Private/Public và ghi vào trạng thái write-ahead; sau đó đặt `DefaultOutboundAction = Block`. Quy tắc Inbound giữ nguyên.
- Khi tắt/ngắt kết nối, client chỉ xóa nhóm quy tắc của mình và khôi phục đúng các giá trị profile đã chụp.
- Kill Switch **chỉ được bật sau khi** tunnel có handshake và IP công khai đã được xác minh. Nếu firewall không áp dụng được, kết nối bị hủy và hoàn tác.

Lưu ý về RDP: Windows có thể coi giao diện WireGuard mới là mạng "Public" và áp dụng quy tắc firewall chặn RDP. Vì vậy client chủ động thêm tuyến `/32` qua NIC vật lý cho peer RDP 3389, IP endpoint và IP quản trị, đồng thời không sửa firewall inbound của Windows. Không có tuyến bypass hợp lệ cho RDP/endpoint → hủy kết nối.

> **Giới hạn quan trọng của Kill Switch:** đây là lớp bảo vệ dựa trên `DefaultOutboundAction = Block` của Windows Firewall, **không phải WFP kill switch tuyệt đối**. Windows Firewall ưu tiên quy tắc Allow/Block tường minh trước default action, nên các quy tắc Outbound `Allow` đang bật sẵn trong `ActiveStore` (mặc định của Windows, GPO hoặc phần mềm bên thứ ba) vẫn có thể cho phép lưu lượng ngoài tunnel. Client không vô hiệu hóa các quy tắc có sẵn vì làm vậy rất rủi ro cho RDP/quản trị. Nếu cần chống rò rỉ tuyệt đối, hãy tự rà soát và khóa các outbound rule có sẵn, tắt IPv6 và/hoặc dùng giải pháp WFP chuyên dụng.
>
> **Cảnh báo:** toàn bộ hành vi firewall/định tuyến/RDP ở trên mới được kiểm chứng bằng đọc thông số hệ thống và test logic, **chưa chạy live** với quyền Administrator + WireGuard. Trước khi dùng trên máy quan trọng, hãy thử trên máy có đường truy cập dự phòng. Khi tunnel lỗi và Kill Switch đang bật, default outbound bị đặt `Block` và các quy tắc của SUZ VPN chỉ mở tunnel/endpoint/RDP/DNS; tuy nhiên các quy tắc Allow có sẵn của Windows hoặc phần mềm khác vẫn có thể cho phép lưu lượng ngoài tunnel.

## Bảo mật

- **Không hard-code token** ở bất kỳ đâu; repo chỉ có giá trị mẫu `replace-with-...`.
- Client lưu API token và GitHub token trong **Windows Credential Manager** (generic credential, local machine) với tên `SUZVPN/api-token`, `SUZVPN/github-token`. `client.json` chỉ chứa cấu hình không bí mật.
- Khóa riêng tư WireGuard và preshared key chỉ nằm trong bộ nhớ tiến trình, `SuzVpn.conf` (ACL `SYSTEM` + `Administrators`) và response API. Chúng không được ghi log, không xuất hiện trong tham số tiến trình (backend truyền preshared key cho `wg` qua tệp tạm `0600`), không được in trong workflow.
- `FileClientLogger` + `SecretRedactor` che token/khóa; thông báo lỗi từ API là thông điệp tiếng Việt đã kiểm soát, không trả chi tiết nội bộ/nội dung response.
- Backend: mọi endpoint `/v1/*` yêu cầu `Authorization: Bearer`, so sánh hằng thời gian; `/healthz` công khai và không chứa dữ liệu; header `Cache-Control: no-store`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`; state và `backend.env` chỉ root đọc (`0600`/`0700`).
- Client GitHub chỉ gọi các tài nguyên GitHub theo cấu hình (`GitHubApiBaseUrl` bắt buộc HTTPS).
- Workflow chỉ có `permissions: contents: read`, token nằm trong curl config tạm, response body không in ra log.

Chi tiết triển khai: [src/SuzVpn.Core/Security](src/SuzVpn.Core/Security), [src/SuzVpn.Core/Crypto](src/SuzVpn.Core/Crypto), [backend/SuzVpn.Backend/Security](backend/SuzVpn.Backend/Security), [.github/workflows/vpn-session.yml](.github/workflows/vpn-session.yml).

## Cấu hình

### Client (`%ProgramData%\SUZ VPN\client.json`)

Mẫu: [`config/client.sample.json`](config/client.sample.json).

| Trường | Mặc định | Ý nghĩa |
| --- | --- | --- |
| `backendUrl` | — | URL HTTPS của Session API (HTTP chỉ với localhost) |
| `apiMode` | `direct` | `direct` hoặc `github` |
| `githubOwner`, `githubRepo` | — | Repo chứa workflow (chế độ `github`) |
| `githubRef` | `main` | Nhánh/tag của workflow |
| `githubWorkflowFile` | `vpn-session.yml` | Tên workflow file |
| `githubApiBaseUrl` | `https://api.github.com` | GitHub REST API (HTTPS) |
| `killSwitchEnabled` | `true` | Bật Kill Switch sau khi xác minh tunnel |
| `extraProtectedIps` | rỗng | IPv4 quản trị bổ sung cần bypass (cách nhau bởi dấu phẩy) |
| `sessionTtlSeconds` | `21600` | Thời hạn phiên, 60–21600 giây |
| `githubTimeoutSeconds` | `180` | Thời gian chờ workflow tối đa, 30–600 giây |
| `ipCheckUrl` | `https://api.ipify.org?format=json` | URL HTTPS trả IPv4 thuần hoặc JSON có trường `ip` |
| `pingTarget` | `1.1.1.1` | IP/hostname để đo ping |
| `wireGuardDirectory` | rỗng | Thư mục WireGuard tùy chọn (rỗng = tự dò `Program Files\WireGuard`) |
| `sessionLabel` | rỗng | Nhãn phiên (tối đa 64 ký tự) |

### Backend (`/etc/suz-vpn/backend.env`)

Mẫu đầy đủ: [`backend/deploy/backend.env.example`](backend/deploy/backend.env.example).

| Biến | Mặc định | Ý nghĩa |
| --- | --- | --- |
| `SUZ_API_TOKEN` | — (bắt buộc, ≥ 24 ký tự) | Bearer token cho `/v1/*` |
| `SUZ_ENDPOINT` | — (bắt buộc) | `host:port` công khai của WireGuard (ví dụ `vpn.example.com:51820`) |
| `SUZ_LISTEN_URL` | `http://127.0.0.1:8787` | Địa chỉ API lắng nghe (giữ loopback, đưa ra ngoài bằng Caddy HTTPS) |
| `SUZ_EXIT_IPS` | — (bắt buộc) | Danh sách IPv4 thoát, cách nhau bởi dấu phẩy; ≥ 2 để Đổi IP |
| `SUZ_WAN_INTERFACE` | `eth0` | NIC WAN vật lý |
| `SUZ_WG_INTERFACE` | `wg0` | Giao diện WireGuard |
| `SUZ_TUNNEL_SUBNET` | `10.66.0.0/24` | Subnet tunnel (prefix /16–/29) |
| `SUZ_DNS` | `1.1.1.1,1.0.0.1` | DNS đẩy cho client |
| `SUZ_DATA_DIR` | `/var/lib/suz-vpn` | Nơi lưu `state.json` (root, 0700) |
| `SUZ_MAX_TTL_SECONDS` | `21600` | Trần TTL (cứng 6 giờ) |
| `SUZ_MAX_ACTIVE_SESSIONS` | `32` | Số phiên đồng thời tối đa (1–250) |
| `SUZ_SWEEP_INTERVAL_SECONDS` | `5` | Chu kỳ dọn phiên hết hạn |
| `SUZ_WG_DRIVER` | `linux` | `linux` cho production; `memory` chỉ cho test |

## API backend

Tất cả endpoint `/v1/*` yêu cầu `Authorization: Bearer <SUZ_API_TOKEN>`.

| Phương thức & đường dẫn | Mô tả |
| --- | --- |
| `GET /healthz` | Công khai: `status`, `version`, `serverTime` |
| `GET /v1/status` | Trạng thái backend: số phiên active/tối đa, số exit IP, giờ máy chủ |
| `GET /v1/sessions` | Liệt kê phiên (tóm tắt, không có khóa) |
| `POST /v1/sessions` | Tạo phiên: `{ requestId, clientPublicKey, ttlSeconds?, excludeExitIp?, label? }` → envelope gồm thông tin kết nối + preshared key. Idempotent theo `requestId` + cùng `clientPublicKey` |
| `GET /v1/sessions/by-request/{requestId}` | Tìm phiên theo request ID (404 nếu chưa có) |
| `GET /v1/sessions/{sessionId}` | Lấy envelope phiên (chỉ khi còn active) |
| `DELETE /v1/sessions/{sessionId}` | Thu hồi phiên và gỡ peer; idempotent |

Mã lỗi tiêu biểu: `409 no_alternate_exit` (không còn IP thoát khác), `409 request_conflict`, `409 max_sessions`, `401 unauthorized`.

## Cấu trúc kho mã

```
├─ src/
│  ├─ SuzVpn.Core/          Thư viện dùng chung: model, API client, GitHub client, provisioning,
│  │                        WireGuard config builder, routing planner, redaction, config store
│  └─ SuzVpn.Client/        Ứng dụng WPF (net8.0-windows): ViewModels, Views, Services, Themes
├─ backend/
│  ├─ SuzVpn.Backend/       ASP.NET Core 8 Session API + Linux WireGuard driver + nftables
│  └─ deploy/               install.sh, systemd unit, Caddyfile.example, backend.env.example
├─ tests/
│  ├─ SuzVpn.Core.Tests/    62 test
│  └─ SuzVpn.Backend.Tests/ 41 test (WebApplicationFactory + InMemoryWireGuardDriver)
├─ tools/SuzVpn.UiSnapshot/ Render ảnh giao diện từ trạng thái preview (không chạm mạng/tunnel)
├─ scripts/
│  ├─ build.ps1             Đóng gói release + SHA256SUMS.txt
│  └─ generate-icon.ps1     Sinh app.ico
├─ .github/workflows/       vpn-session.yml, ci.yml, release.yml
├─ config/                  client.sample.json, backend.env.example
└─ docs/screenshots/        Ảnh giao diện từ chế độ preview
```

## Xây dựng, kiểm thử và phát hành

Yêu cầu: .NET 8 SDK, Windows (để build/publish WPF), `tar` (có sẵn trên Windows 10/11 và runner GitHub).

```powershell
# Kiểm thử
dotnet test tests/SuzVpn.Core.Tests/SuzVpn.Core.Tests.csproj -c Release
dotnet test tests/SuzVpn.Backend.Tests/SuzVpn.Backend.Tests.csproj -c Release

# Build toàn bộ solution (gồm WPF client)
dotnet build SuzVpn.sln -c Release

# Đóng gói release (chạy test + publish win-x64, win-arm64, linux-x64 + checksum)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build.ps1 -Version 1.0.0

# Render lại ảnh giao diện preview
dotnet build tools/SuzVpn.UiSnapshot/SuzVpn.UiSnapshot.csproj -c Release
tools/SuzVpn.UiSnapshot/bin/Release/net8.0-windows/SuzVpn.UiSnapshot.exe artifacts/ui-snapshots disconnected provisioning ready connected rotating error settings confirm
```

Artifact đầu ra trong `artifacts/release/` (cũng là asset của GitHub Release):

| Tệp | Nội dung |
| --- | --- |
| `SUZ-VPN-1.0.0-win-x64.zip` | `SUZ-VPN.exe` (self-contained single-file) + `README.txt` |
| `SUZ-VPN-1.0.0-win-arm64.zip` | `SUZ-VPN.exe` (self-contained single-file) + `README.txt` |
| `suz-vpn-backend-1.0.0-linux-x64.tar.gz` | `suz-vpn-backend`, `install.sh`, `suz-vpn-api.service`, `Caddyfile.example`, `backend.env.example` |
| `SHA256SUMS.txt` | SHA-256 cho ba tệp trên |

Kiểm tra tải xuống: `Get-FileHash .\SUZ-VPN-1.0.0-win-x64.zip -Algorithm SHA256` (PowerShell) hoặc `sha256sum -c SHA256SUMS.txt` (Linux).

Workflow:

- **`ci.yml`** — trên push/PR vào `main`: Windows build solution + chạy 2 bộ test + render UI snapshot; Ubuntu chạy test backend/Core, publish backend `linux-x64`, `bash -n install.sh` và kiểm tra bit thực thi.
- **`release.yml`** — khi đẩy tag `v*` (hoặc `workflow_dispatch` với tên tag): chạy test, gọi `scripts/build.ps1`, upload artifact, tạo GitHub Release kèm checksum bằng `gh` (`contents: write`).
- **`vpn-session.yml`** — control plane tạo/thu hồi phiên như mô tả ở trên.

Phát hành bản mới:

```bash
git tag v1.0.0
git push origin v1.0.0
```

## Giới hạn đã biết

- **Chỉ IPv4 qua tunnel.** IPv6 không được định tuyến qua WireGuard trong v1. Khi Kill Switch bật, IPv6 cũng chịu `DefaultOutboundAction = Block`, nhưng các quy tắc Allow sẵn có (ví dụ Core Networking IPv6 của Windows) vẫn có thể cho IPv6 đi trực tiếp. Để tránh rò rỉ IPv6, hãy tắt IPv6 trên NIC hoặc khóa các quy tắc outbound IPv6; khi Kill Switch tắt, IPv6 luôn đi trực tiếp ra Internet.
- **Tối đa 6 giờ/phiên** (backend ép cứng `21600` giây). Hết hạn → tự ngắt + thu hồi.
- Ứng dụng phải đang chạy để giữ tunnel/giám sát. Đóng ứng dụng sẽ ngắt tunnel (phiên backend còn hiệu lực đến khi hết hạn).
- Kill Switch dùng `ActiveStore`: không tồn tại sau reboot. Nếu ứng dụng bị kill đột ngột, firewall có thể vẫn ở trạng thái chặn cho tới khi bạn mở lại ứng dụng (tự khôi phục) hoặc reboot Windows. Ứng dụng **không tự reboot máy**.
- **Đổi IP** cần ≥ 2 IPv4 thật sự được provider route tới VPS; không thể tạo IP mới nếu VPS chỉ có một địa chỉ.
- GitHub-hosted runner không được dùng làm relay VPN và không thể cung cấp endpoint vào ổn định; data plane luôn là VPS tự quản.
- Chưa có installer MSI/ký số code cho `SUZ-VPN.exe`; ứng dụng yêu cầu quyền Administrator qua manifest.
- Chưa kiểm chứng live các luồng mạng/firewall/RDP/WireGuard/VPS/GitHub Actions như mô tả ở [Trạng thái kiểm thử](#trạng-thái-kiểm-thử).

## Xử lý sự cố

| Hiện tượng | Nguyên nhân thường gặp / cách xử lý |
| --- | --- |
| "Chưa tìm thấy WireGuard cho Windows" | Cài WireGuard for Windows chính thức đúng kiến trúc, hoặc chỉ định thư mục trong Cài đặt |
| "Không kết nối được tới backend" | Kiểm tra Backend URL HTTPS, chứng chỉ TLS (Caddy), DNS, firewall TCP 443 |
| `401 unauthorized` | API token sai hoặc chưa lưu; nhập lại token trong Cài đặt |
| Workflow GitHub `Failed` | Kiểm tra repo secrets `SUZ_API_URL`/`SUZ_API_TOKEN`, quyền PAT (Actions read/write), tab Actions (log không chứa khóa riêng tư) |
| Workflow `Queued` lâu | Runner bận hoặc repo chưa bật Actions; tăng "Thời gian chờ GitHub" hoặc dùng chế độ `direct` |
| Kết nối dừng ở "không có handshake" | UDP 51820 bị chặn, `SUZ_ENDPOINT` sai, `wg0` trên VPS chưa chạy; xem `wg show` và `journalctl -u suz-vpn-api` trên VPS |
| "IP công khai thực tế không khớp IP thoát của phiên" | `SUZ_EXIT_IPS` không được provider route tới VPS hoặc quy tắc SNAT/nftables lỗi; kiểm tra `nft list table inet suz_vpn` và `ip addr` trên VPS |
| `409 no_alternate_exit` khi Đổi IP | VPS chỉ có một IP thoát hoặc IP khác không còn khả dụng; thêm IPv4 phụ vào `SUZ_EXIT_IPS` và chạy lại cài đặt/khởi động lại dịch vụ |
| "Không bật được Kill Switch" | Kiểm tra Windows Firewall service, phần mềm bảo mật bên thứ ba, quyền Administrator; xem nhật ký ứng dụng (không chứa khóa) |
| RDP không vào được sau khi kết nối | Ngắt kết nối bằng console/IPMI, kiểm tra log và trạng thái `%ProgramData%\SUZ VPN\backup\vpn-state.json`; khởi động lại ứng dụng để tự khôi phục hoặc reboot để xóa `ActiveStore` |
| Ứng dụng báo chưa dọn sạch cấu hình mạng | Để ứng dụng mở, bộ theo dõi sẽ tự thử lại mỗi 5 giây; hoặc khởi động lại ứng dụng để phát lại trạng thái write-ahead |

## Luân chuyển token

- **GitHub PAT đã dùng trong quá trình thiết lập repo này đã bị lộ trong lịch sử trò chuyện** — hãy thu hồi (revoke) ngay sau khi thiết lập xong và tạo PAT mới (fine-grained, chỉ repo này, Actions read/write + Contents read) nếu bạn tiếp tục dùng chế độ GitHub Actions.
- `SUZ_API_TOKEN`: tạo token mới (`openssl rand -hex 32`), cập nhật `/etc/suz-vpn/backend.env` trên VPS, `systemctl restart suz-vpn-api`, cập nhật repo secret `SUZ_API_TOKEN` (nếu dùng GitHub mode), rồi nhập lại token trong Cài đặt của client. Token cũ mất hiệu lực ngay sau khi backend khởi động lại.
- Không dán token khóa riêng tư vào issue, log, ảnh chụp màn hình hay commit.
