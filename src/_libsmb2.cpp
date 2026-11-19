// Python binding for libsmb2: synchronous client API.
#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include <fcntl.h>
#include <cerrno>
#include <cstdint>
#include <string>
#include <vector>

extern "C" {
#include <smb2/smb2.h>
#include <smb2/libsmb2.h>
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
            smb2_destroy_context(m_smb2);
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

private:
    smb2_context* m_smb2 = nullptr;
    bool m_connected = false;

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
        .def("rename", &Session::rename, py::arg("from_path"), py::arg("to_path"));
}
