// Python binding for libsmb2: synchronous client API.
#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include <fcntl.h>
#include <poll.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <map>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

extern "C" {
#include <smb2/smb2.h>
#include <smb2/libsmb2.h>
#include <smb2/libsmb2-raw.h>
#include <smb2/smb2-errors.h>
}

namespace py = pybind11;

// Raise OSError(errno, message). Python maps the errno to FileNotFoundError,
// PermissionError, and so on.
[[noreturn]] static void raise_oserror(int err, const std::string& message)
{
    PyErr_SetObject(PyExc_OSError, py::make_tuple(err, message).ptr());
    throw py::error_already_set();
}

class Session
{
public:
    Session()
    {
        m_smb2 = smb2_init_context();
        if (!m_smb2)
        {
            raise_oserror(ENOMEM, "smb2_init_context failed");
        }
    }

    ~Session()
    {
        if (m_smb2)
        {
            if (m_connected)
            {
                smb2_disconnect_share(m_smb2);
            }
            // Pending requests are flushed with an error callback here, so
            // m_pending must still be alive: it is destroyed after this body.
            smb2_destroy_context(m_smb2);
            m_smb2 = nullptr;
        }
    }

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    void connect(const std::string& server, const std::string& share, const std::string& user,
                 const std::string& password, const std::string& domain, bool signing, int timeout)
    {
        require_context();
        smb2_set_user(m_smb2, user.c_str());
        smb2_set_password(m_smb2, password.c_str());
        if (!domain.empty())
        {
            smb2_set_domain(m_smb2, domain.c_str());
        }
        smb2_set_security_mode(m_smb2, signing ? SMB2_NEGOTIATE_SIGNING_ENABLED : 0);
        if (timeout > 0)
        {
            smb2_set_timeout(m_smb2, timeout);
        }
        int rc;
        {
            py::gil_scoped_release nogil;   // blocking network call
            rc = smb2_connect_share(m_smb2, server.c_str(), share.c_str(), user.c_str());
        }
        check(rc);
        m_connected = true;
    }

    void disconnect()
    {
        if (m_connected)
        {
            m_connected = false;
            py::gil_scoped_release nogil;
            smb2_disconnect_share(m_smb2);
        }
    }

    bool connected() const { return m_connected; }

    py::bytes read_file(const std::string& path)
    {
        require_connected();
        smb2fh* fh = open(path, O_RDONLY);
        std::string out;
        const uint32_t chunk = smb2_get_max_read_size(m_smb2) ? smb2_get_max_read_size(m_smb2) : 65536;
        std::vector<uint8_t> buf(chunk);
        uint64_t offset = 0;
        int rc = 0;
        while (true)
        {
            {
                py::gil_scoped_release nogil;
                rc = smb2_pread(m_smb2, fh, buf.data(), chunk, offset);
            }
            if (rc <= 0)
            {
                break;
            }
            out.append(reinterpret_cast<const char*>(buf.data()), static_cast<size_t>(rc));
            offset += static_cast<uint64_t>(rc);
        }
        close_quietly(fh);
        check(rc);   // rc == 0 is end of file
        return py::bytes(out);
    }

    void write_file(const std::string& path, const py::bytes& data, bool truncate)
    {
        require_connected();
        std::string payload = data;   // copy, so the GIL can be released
        smb2fh* fh = open(path, O_WRONLY | O_CREAT | (truncate ? O_TRUNC : 0));
        const uint32_t chunk = smb2_get_max_write_size(m_smb2) ? smb2_get_max_write_size(m_smb2) : 65536;
        uint64_t offset = 0;
        int rc = 0;
        while (offset < payload.size())
        {
            const uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(chunk, payload.size() - offset));
            {
                py::gil_scoped_release nogil;
                rc = smb2_pwrite(m_smb2, fh, reinterpret_cast<const uint8_t*>(payload.data()) + offset, n, offset);
            }
            if (rc < 0)
            {
                break;
            }
            offset += static_cast<uint64_t>(rc);
        }
        close_quietly(fh);
        check(rc);
    }

    py::dict stat(const std::string& path)
    {
        require_connected();
        smb2_stat_64 st{};
        int rc;
        {
            py::gil_scoped_release nogil;
            rc = smb2_stat(m_smb2, path.c_str(), &st);
        }
        check(rc);
        return stat_to_dict(st);
    }

    std::vector<std::string> listdir(const std::string& path)
    {
        require_connected();
        smb2dir* dir = smb2_opendir(m_smb2, path.c_str());
        if (!dir)
        {
            raise_oserror(EIO, smb2_get_error(m_smb2));
        }
        std::vector<std::string> names;
        while (smb2dirent* ent = smb2_readdir(m_smb2, dir))
        {
            const std::string name = ent->name;
            if (name != "." && name != "..")
            {
                names.push_back(name);
            }
        }
        smb2_closedir(m_smb2, dir);
        return names;
    }

    void mkdir(const std::string& path)  { simple(&smb2_mkdir, path); }
    void rmdir(const std::string& path)  { simple(&smb2_rmdir, path); }
    void unlink(const std::string& path) { simple(&smb2_unlink, path); }

    void rename(const std::string& from, const std::string& to)
    {
        require_connected();
        int rc;
        {
            py::gil_scoped_release nogil;
            rc = smb2_rename(m_smb2, from.c_str(), to.c_str());
        }
        check(rc);
    }

    // ------------------------------------------------------------------
    // Raw asynchronous layer.
    //
    // submit_*() queue one SMB2 request and return an id. Nothing is sent
    // until the session is serviced by poll() or wait(), which release the
    // GIL while they block. Replies are copied into a Pending record by a
    // callback that runs inside smb2_service() and never touches Python.
    // take(id) returns the record as a dict once is_done(id) is true.
    // ------------------------------------------------------------------

    uint64_t submit_create(const std::string& path, uint32_t desired_access, uint32_t file_attributes,
                           uint32_t share_access, uint32_t disposition, uint32_t options, uint8_t oplock,
                           uint32_t impersonation, const py::bytes& contexts)
    {
        require_idle_connected();
        auto p = make_pending(KIND_CREATE);
        p->path = path;
        p->keep = std::string(contexts);
        smb2_create_request req{};
        req.requested_oplock_level = oplock;
        req.impersonation_level = impersonation;
        req.desired_access = desired_access;
        req.file_attributes = file_attributes;
        req.share_access = share_access;
        req.create_disposition = disposition;
        req.create_options = options;
        req.name = p->path.c_str();
        req.create_context = p->keep.empty() ? nullptr : reinterpret_cast<uint8_t*>(&p->keep[0]);
        req.create_context_length = static_cast<uint32_t>(p->keep.size());
        smb2_pdu* pdu = smb2_cmd_create_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    uint64_t submit_close(const py::bytes& file_id, uint16_t flags)
    {
        require_idle_connected();
        auto p = make_pending(KIND_CLOSE);
        smb2_close_request req{};
        req.flags = flags;
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_close_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    uint64_t submit_notify(const py::bytes& file_id, uint16_t flags, uint32_t filter, uint32_t output_len)
    {
        require_idle_connected();
        auto p = make_pending(KIND_NOTIFY);
        smb2_change_notify_request req{};
        req.flags = flags;
        req.output_buffer_length = output_len;
        req.completion_filter = filter;
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_change_notify_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    uint64_t submit_ioctl(const py::bytes& file_id, uint32_t ctl_code, const py::bytes& input,
                          uint32_t max_output, uint32_t flags)
    {
        require_idle_connected();
        auto p = make_pending(KIND_IOCTL);
        p->keep = std::string(input);   // libsmb2 does NOT copy ioctl input: it must outlive the send
        smb2_ioctl_request req{};
        req.ctl_code = ctl_code;
        req.max_output_response = max_output;
        req.flags = flags;
        req.input_count = static_cast<uint32_t>(p->keep.size());
        req.input = p->keep.empty() ? nullptr : &p->keep[0];
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_ioctl_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    uint64_t submit_lock(const py::bytes& file_id, const std::vector<std::tuple<uint64_t, uint64_t, uint32_t>>& locks,
                         uint8_t sequence_number, uint32_t sequence_index)
    {
        require_idle_connected();
        if (locks.empty() || locks.size() > 0xffff)
        {
            throw py::value_error("lock needs between 1 and 65535 elements");
        }
        if (sequence_number > 15)
        {
            throw py::value_error("lock sequence number is 4 bits (0..15)");
        }
        auto p = make_pending(KIND_LOCK);
        for (const auto& l : locks)
        {
            smb2_lock_element e{};
            e.offset = std::get<0>(l);
            e.length = std::get<1>(l);
            e.flags = std::get<2>(l);
            p->locks.push_back(e);
        }
        smb2_lock_request req{};
        req.lock_count = static_cast<uint16_t>(p->locks.size());
        req.lock_sequence_number = sequence_number;
        req.lock_sequence_index = sequence_index;
        req.locks = p->locks.data();
        copy_file_id(file_id, req.file_id);
        smb2_pdu* pdu = smb2_cmd_lock_async(m_smb2, &req, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    uint64_t submit_echo()
    {
        require_idle_connected();
        auto p = make_pending(KIND_ECHO);
        smb2_pdu* pdu = smb2_cmd_echo_async(m_smb2, &Session::on_done, p.get());
        return enqueue(std::move(p), pdu);
    }

    // Ask the server to cancel an outstanding request. The original request still
    // completes, usually with STATUS_CANCELLED. CANCEL has no server reply: libsmb2
    // completes it locally once sent, and its record is released automatically.
    void submit_cancel(uint64_t id)
    {
        require_idle_connected();
        auto it = m_pending.find(id);
        if (it == m_pending.end())
        {
            throw py::key_error("unknown request id");
        }
        if (it->second->done)
        {
            throw py::value_error("request already completed");
        }
        auto p = make_pending(KIND_CANCEL);
        smb2_pdu* pdu = smb2_cmd_cancel_async(m_smb2, it->second->msg_id, &Session::on_done, p.get());
        enqueue(std::move(p), pdu);
    }

    bool is_done(uint64_t id) const
    {
        auto it = m_pending.find(id);
        if (it == m_pending.end())
        {
            throw py::key_error("unknown request id");
        }
        return it->second->done;
    }

    size_t pending_count() const { return m_pending.size(); }

    // Wait up to timeout_ms (-1 = forever) for socket activity, then process it.
    // Returns the ids of requests that completed. GIL is released while blocking.
    std::vector<uint64_t> poll(int timeout_ms)
    {
        require_connected();
        std::vector<uint64_t> before = done_ids();
        service_once(timeout_ms);
        return newly_done(before);
    }

    // Service the session until request `id` completes or timeout_ms (-1 = forever)
    // expires. Returns true if it completed. Ctrl-C raises KeyboardInterrupt.
    bool wait(uint64_t id, int timeout_ms)
    {
        require_connected();
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms < 0 ? 0 : timeout_ms);
        while (!is_done(id))
        {
            int slice = 100;   // short slices: lets Python signals run and picks up requests submitted meanwhile
            if (timeout_ms >= 0)
            {
                const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
                if (left <= 0)
                {
                    return false;
                }
                slice = static_cast<int>(std::min<long long>(slice, left));
            }
            service_once(slice);
        }
        return true;
    }

    // Remove a finished request and return its result as a dict.
    py::dict take(uint64_t id)
    {
        auto it = m_pending.find(id);
        if (it == m_pending.end())
        {
            throw py::key_error("unknown request id");
        }
        if (!it->second->done)
        {
            throw py::value_error("request has not completed");
        }
        std::unique_ptr<Pending> p = std::move(it->second);
        m_pending.erase(it);

        py::dict d;
        static const char* names[] = {"create", "close", "notify", "ioctl", "lock", "echo", "cancel"};
        d["kind"] = names[p->kind];
        d["status"] = p->status;   // NT status, 0 = success
        d["errno"] = p->status ? nterror_to_errno(p->status) : 0;
        d["message"] = p->status ? std::string(nterror_to_str(p->status)) : std::string();
        switch (p->kind)
        {
        case KIND_CREATE:
            d["file_id"] = py::bytes(p->file_id);
            d["oplock_level"] = p->oplock;
            d["flags"] = p->rflags;
            d["create_action"] = p->create_action;
            d["creation_time"] = p->times[0];
            d["last_access_time"] = p->times[1];
            d["last_write_time"] = p->times[2];
            d["change_time"] = p->times[3];
            d["allocation_size"] = p->alloc;
            d["end_of_file"] = p->eof;
            d["file_attributes"] = p->file_attributes;
            d["contexts"] = py::bytes(p->blob);
            break;
        case KIND_IOCTL:
            d["ctl_code"] = p->ctl_code;
            d["output"] = py::bytes(p->blob);
            break;
        case KIND_NOTIFY:
        {
            py::list changes;
            for (const auto& c : p->changes)
            {
                changes.append(py::make_tuple(c.first, py::str(c.second)));
            }
            d["changes"] = changes;
            break;
        }
        default:
            break;
        }
        return d;
    }

    void set_timeout(int seconds)
    {
        require_context();
        smb2_set_timeout(m_smb2, seconds);
    }

    int fileno() const
    {
        require_connected();
        return static_cast<int>(smb2_get_fd(m_smb2));
    }

private:
    smb2_context* m_smb2 = nullptr;
    bool m_connected = false;

    enum Kind { KIND_CREATE, KIND_CLOSE, KIND_NOTIFY, KIND_IOCTL, KIND_LOCK, KIND_ECHO, KIND_CANCEL };

    struct Pending
    {
        Kind kind = KIND_ECHO;
        bool done = false;
        uint32_t status = 0;
        uint64_t msg_id = 0;
        std::string path;                       // kept alive until the request is sent
        std::string keep;                       // create contexts / ioctl input
        std::vector<smb2_lock_element> locks;
        // create
        std::string file_id;
        uint8_t oplock = 0, rflags = 0;
        uint32_t create_action = 0, file_attributes = 0;
        uint64_t times[4] = {0, 0, 0, 0}, alloc = 0, eof = 0;
        std::string blob;                       // create contexts out / ioctl output
        // ioctl
        uint32_t ctl_code = 0;
        // notify
        std::vector<std::pair<uint32_t, std::string>> changes;
    };

    std::map<uint64_t, std::unique_ptr<Pending>> m_pending;
    uint64_t m_next_id = 1;
    std::atomic<bool> m_servicing{false};
    bool m_broken = false;


    std::unique_ptr<Pending> make_pending(Kind kind)
    {
        auto p = std::make_unique<Pending>();
        p->kind = kind;
        return p;
    }

    static void copy_file_id(const py::bytes& in, smb2_file_id out)
    {
        const std::string s = in;
        if (s.size() != SMB2_FD_SIZE)
        {
            throw py::value_error("file_id must be exactly 16 bytes");
        }
        std::memcpy(out, s.data(), SMB2_FD_SIZE);
    }

    uint64_t enqueue(std::unique_ptr<Pending> p, smb2_pdu* pdu)
    {
        if (!pdu)
        {
            raise_oserror(EIO, smb2_get_error(m_smb2));
        }
        smb2_queue_pdu(m_smb2, pdu);
        p->msg_id = smb2_get_pdu_message_id(m_smb2, pdu);
        const uint64_t id = m_next_id++;
        m_pending[id] = std::move(p);
        return id;
    }

    // Runs inside smb2_service() with the GIL released: copy, never call Python.
    static void on_done(smb2_context* smb2, int status, void* command_data, void* cb_data)
    {
        Pending* p = static_cast<Pending*>(cb_data);
        p->status = static_cast<uint32_t>(status);
        if (status == 0 && command_data)
        {
            switch (p->kind)
            {
            case KIND_CREATE:
            {
                auto* r = static_cast<smb2_create_reply*>(command_data);
                p->file_id.assign(reinterpret_cast<const char*>(r->file_id), SMB2_FD_SIZE);
                p->oplock = r->oplock_level;
                p->rflags = r->flags;
                p->create_action = r->create_action;
                p->file_attributes = r->file_attributes;
                p->times[0] = r->creation_time;
                p->times[1] = r->last_access_time;
                p->times[2] = r->last_write_time;
                p->times[3] = r->change_time;
                p->alloc = r->allocation_size;
                p->eof = r->end_of_file;
                if (r->create_context && r->create_context_length)
                {
                    p->blob.assign(reinterpret_cast<const char*>(r->create_context), r->create_context_length);
                }
                break;
            }
            case KIND_IOCTL:
            {
                auto* r = static_cast<smb2_ioctl_reply*>(command_data);
                p->ctl_code = r->ctl_code;
                if (r->output && r->output_count)
                {
                    p->blob.assign(static_cast<const char*>(r->output), r->output_count);
                }
                break;
            }
            case KIND_NOTIFY:
            {
                auto* r = static_cast<smb2_change_notify_reply*>(command_data);
                if (r->output && r->output_buffer_length)
                {
                    smb2_iovec vec;
                    vec.buf = r->output;
                    vec.len = r->output_buffer_length;
                    auto* fnc = static_cast<smb2_file_notify_change_information*>(
                        calloc(1, sizeof(smb2_file_notify_change_information)));
                    if (!fnc)
                    {
                        p->status = SMB2_STATUS_INSUFFICIENT_RESOURCES;
                    }
                    else if (smb2_decode_filenotifychangeinformation(smb2, fnc, &vec, 0) == 0)
                    {
                        for (auto* c = fnc; c; c = c->next)
                        {
                            p->changes.emplace_back(c->action, c->name ? c->name : "");
                        }
                    }
                    else
                    {
                        p->status = SMB2_STATUS_INVALID_NETWORK_RESPONSE;
                    }
                    if (fnc)
                    {
                        free_smb2_file_notify_change_information(smb2, fnc);
                    }
                }
                break;
            }
            default:
                break;
            }
        }
        p->done = true;
    }

    std::vector<uint64_t> done_ids() const
    {
        std::vector<uint64_t> v;
        for (const auto& kv : m_pending)
        {
            if (kv.second->done)
            {
                v.push_back(kv.first);
            }
        }
        return v;
    }

    std::vector<uint64_t> newly_done(const std::vector<uint64_t>& before) const
    {
        std::vector<uint64_t> now = done_ids(), out;
        std::set_difference(now.begin(), now.end(), before.begin(), before.end(), std::back_inserter(out));
        return out;
    }

    // One poll(2) + smb2_service() round, GIL released while blocking.
    void service_once(int timeout_ms)
    {
        if (m_broken)
        {
            raise_oserror(ECONNRESET, "connection is broken; disconnect and reconnect");
        }
        struct pollfd pfd;
        std::memset(&pfd, 0, sizeof(pfd));
        pfd.fd = static_cast<int>(smb2_get_fd(m_smb2));
        pfd.events = static_cast<short>(smb2_which_events(m_smb2));
        if (pfd.fd < 0)
        {
            raise_oserror(ENOTCONN, "no socket");
        }
        int rc;
        {
            py::gil_scoped_release nogil;
            rc = ::poll(&pfd, 1, timeout_ms);
        }
        if (rc < 0 && errno != EINTR)
        {
            raise_oserror(errno, "poll failed");
        }
        if (PyErr_CheckSignals() != 0)
        {
            throw py::error_already_set();   // KeyboardInterrupt etc.
        }
        if (rc <= 0 || pfd.revents == 0)
        {
            return;
        }
        int sr;
        {
            py::gil_scoped_release nogil;
            m_servicing = true;
            sr = smb2_service(m_smb2, pfd.revents);
            m_servicing = false;
        }
        if (sr < 0)
        {
            m_broken = true;
            raise_oserror(ECONNRESET, smb2_get_error(m_smb2));
        }
        // Nobody holds the id of a CANCEL request, so drop it once it has completed.
        for (auto it = m_pending.begin(); it != m_pending.end();)
        {
            if (it->second->kind == KIND_CANCEL && it->second->done)
            {
                it = m_pending.erase(it);
            }
            else
            {
                ++it;
            }
        }
    }

    void require_idle_connected() const
    {
        require_connected();
        if (m_servicing)
        {
            throw std::runtime_error("session is being serviced by another thread; use one thread per Session");
        }
        if (m_broken)
        {
            raise_oserror(ECONNRESET, "connection is broken; disconnect and reconnect");
        }
    }

    void require_context() const
    {
        if (!m_smb2) raise_oserror(EBADF, "session is closed");
    }
    void require_connected() const
    {
        require_context();
        if (!m_connected) raise_oserror(ENOTCONN, "not connected");
    }

    // libsmb2 returns -errno on failure.
    void check(int rc) const
    {
        if (rc < 0)
        {
            raise_oserror(-rc, smb2_get_error(m_smb2));
        }
    }

    smb2fh* open(const std::string& path, int flags)
    {
        smb2fh* fh;
        {
            py::gil_scoped_release nogil;
            fh = smb2_open(m_smb2, path.c_str(), flags);
        }
        if (!fh)
        {
            // smb2_open does not return an errno; the message carries the NT status.
            const std::string msg = smb2_get_error(m_smb2);
            int err = EIO;
            if (msg.find("NO_SUCH_FILE") != std::string::npos || msg.find("OBJECT_NAME_NOT_FOUND") != std::string::npos
                || msg.find("OBJECT_PATH_NOT_FOUND") != std::string::npos)
            {
                err = ENOENT;
            }
            else if (msg.find("ACCESS_DENIED") != std::string::npos)
            {
                err = EACCES;
            }
            raise_oserror(err, msg);
        }
        return fh;
    }

    void close_quietly(smb2fh* fh)
    {
        py::gil_scoped_release nogil;
        smb2_close(m_smb2, fh);
    }

    void simple(int (*fn)(smb2_context*, const char*), const std::string& path)
    {
        require_connected();
        int rc;
        {
            py::gil_scoped_release nogil;
            rc = fn(m_smb2, path.c_str());
        }
        check(rc);
    }

    static py::dict stat_to_dict(const smb2_stat_64& st)
    {
        py::dict d;
        d["type"] = st.smb2_type == SMB2_TYPE_DIRECTORY ? "directory" : (st.smb2_type == SMB2_TYPE_LINK ? "link" : "file");
        d["size"] = st.smb2_size;
        d["nlink"] = st.smb2_nlink;
        d["inode"] = st.smb2_ino;
        d["atime"] = st.smb2_atime;
        d["mtime"] = st.smb2_mtime;
        d["ctime"] = st.smb2_ctime;
        d["btime"] = st.smb2_btime;
        return d;
    }
};

PYBIND11_MODULE(_libsmb2, m)
{
    m.doc() = "Python bindings for libsmb2";
    py::class_<Session>(m, "Session")
        .def(py::init<>())
        .def("connect", &Session::connect, py::arg("server"), py::arg("share"), py::arg("user"), py::arg("password"),
             py::arg("domain") = "", py::arg("signing") = true, py::arg("timeout") = 0)
        .def("disconnect", &Session::disconnect)
        .def_property_readonly("connected", &Session::connected)
        .def("read_file", &Session::read_file, py::arg("path"))
        .def("write_file", &Session::write_file, py::arg("path"), py::arg("data"), py::arg("truncate") = true)
        .def("stat", &Session::stat, py::arg("path"))
        .def("listdir", &Session::listdir, py::arg("path") = "")
        .def("mkdir", &Session::mkdir, py::arg("path"))
        .def("rmdir", &Session::rmdir, py::arg("path"))
        .def("unlink", &Session::unlink, py::arg("path"))
        .def("rename", &Session::rename, py::arg("from_path"), py::arg("to_path"))
        // raw asynchronous layer
        .def("submit_create", &Session::submit_create, py::arg("path"), py::arg("desired_access"),
             py::arg("file_attributes"), py::arg("share_access"), py::arg("disposition"), py::arg("options"),
             py::arg("oplock"), py::arg("impersonation"), py::arg("contexts"))
        .def("submit_close", &Session::submit_close, py::arg("file_id"), py::arg("flags") = 0)
        .def("submit_notify", &Session::submit_notify, py::arg("file_id"), py::arg("flags"), py::arg("filter"),
             py::arg("output_len"))
        .def("submit_ioctl", &Session::submit_ioctl, py::arg("file_id"), py::arg("ctl_code"), py::arg("input"),
             py::arg("max_output"), py::arg("flags"))
        .def("submit_lock", &Session::submit_lock, py::arg("file_id"), py::arg("locks"), py::arg("sequence_number"),
             py::arg("sequence_index"))
        .def("submit_echo", &Session::submit_echo)
        .def("submit_cancel", &Session::submit_cancel, py::arg("request_id"))
        .def("is_done", &Session::is_done, py::arg("request_id"))
        .def("pending_count", &Session::pending_count)
        .def("poll", &Session::poll, py::arg("timeout_ms") = 0)
        .def("wait", &Session::wait, py::arg("request_id"), py::arg("timeout_ms") = -1)
        .def("take", &Session::take, py::arg("request_id"))
        .def("set_timeout", &Session::set_timeout, py::arg("seconds"))
        .def("fileno", &Session::fileno);
}
