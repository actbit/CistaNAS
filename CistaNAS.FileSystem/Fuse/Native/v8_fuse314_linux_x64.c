#define _GNU_SOURCE
#define FUSE_USE_VERSION 31
#include <fuse.h>
#include <fuse_lowlevel.h>
#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#if FUSE_MAJOR_VERSION != 3 || FUSE_MINOR_VERSION != 14 || !defined(__x86_64__)
#error qualified only on Linux x64 libfuse3.14 headers
#endif
struct loop {struct fuse_session *se; int stop; int result;};
static void *serve(void *state) {
    struct loop *l=state;
    struct pollfd p[2]={{.fd=fuse_session_fd(l->se),.events=POLLIN},{.fd=l->stop,.events=POLLIN}};
    struct fuse_buf buf={0};
    l->result=0;
    for (;;) {
        int n=poll(p,2,-1);
        if (n<0 && errno==EINTR) continue;
        if (n<0) {l->result=-errno; break;}
        if (p[1].revents & POLLIN) break;
        if (!(p[0].revents & POLLIN)) {l->result=-EIO; break;}
        n=fuse_session_receive_buf(l->se,&buf);
        if (n==-EINTR) continue;
        if (n<=0) { l->result=n; break; }
        if (buf.flags & FUSE_BUF_IS_FD) { l->result=-EIO; break; }
        fuse_session_process_buf(l->se,&buf);
    }
    free(buf.mem);
    return NULL;
}
static _Thread_local void *(*managed_init)(struct fuse_conn_info *,struct fuse_config *);
static void *initialize(struct fuse_conn_info *conn,struct fuse_config *cfg) {
    conn->want &= ~FUSE_CAP_SPLICE_READ;
    return managed_init ? managed_init(conn,cfg) : NULL;
}
static int run_session(const struct fuse_operations *input,size_t size,
                       const char *mount,int stop,void(*ready)(void),int writable) {
    if (fuse_version()!=314 || size!=sizeof(*input) || !input || !ready
        || !input->getattr || !input->open || !input->read || !input->release
        || !input->init || !input->destroy || !input->opendir || !input->readdir
        || !input->releasedir || !input->flush || !input->access || !input->statfs || !input->fsync)
         return -EINVAL;
    if (stop<0 || (writable && (!input->write || !input->create || !input->truncate
        || !input->mkdir || !input->rename || !input->unlink || !input->rmdir))) return -EINVAL;
    struct fuse_operations ops=*input;
    managed_init=ops.init;
    ops.init=initialize;
    char *av[]={writable ? "cistanas-v8-verified-writer" : "cistanas-v8-readonly",
        "-o", writable ? "rw,nodev,nosuid,noexec,attr_timeout=0" : "ro,nodev,nosuid,noexec,attr_timeout=0"};
    struct fuse_args args=FUSE_ARGS_INIT(3,av);
    struct fuse *f=fuse_new(&args,&ops,sizeof(ops),NULL);
    fuse_opt_free_args(&args);
    if(!f) {managed_init=NULL;return -EINVAL;}
    struct pollfd stopped={.fd=stop,.events=POLLIN};
    int result=0;
    if(poll(&stopped,1,0)>0) goto destroy;
    if(fuse_mount(f,mount)!=0) {result=-EIO;goto destroy;}
    struct loop l={.se=fuse_get_session(f),.stop=stop};
    if (poll(&stopped,1,0)==0) { ready(); serve(&l); }
    result=l.result;
    fuse_unmount(f);
destroy:
    fuse_destroy(f);
    managed_init=NULL;
    return result;
}

/* Separate exported modes: the existing read-only entry cannot select rw. */
int cistanas_fuse_ro_session_314(const struct fuse_operations *input,size_t size,
                                const char *mount,int stop,void(*ready)(void)) {
    return run_session(input,size,mount,stop,ready,0);
}
int cistanas_fuse_rw_session_314(const struct fuse_operations *input,size_t size,
                                const char *mount,int stop,void(*ready)(void)) {
    return run_session(input,size,mount,stop,ready,1);
}
