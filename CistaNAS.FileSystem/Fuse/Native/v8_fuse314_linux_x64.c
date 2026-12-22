#define _GNU_SOURCE
#define FUSE_USE_VERSION 31
#include <fuse.h>
#include <fuse_lowlevel.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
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
static int list_sink(void *opaque,const char *name,const struct stat *st,off_t at,enum fuse_fill_dir_flags flags) {
    (void)st; (void)at; (void)flags;
    if (!strcmp(name,"fixture.bin")) (*(int *)opaque)++;
    return 0;
}
static int verify_no_mount(const struct fuse_operations *o,void(*ready)(void)) {
    struct fuse_conn_info conn={0}; struct fuse_config cfg={0};
    struct fuse_file_info dir={0}, file={0};
    struct stat st={0}; int seen=0;
    const char expected[]="managed-fuse-callbacks";
    char got[sizeof(expected)]={0};
    void *state=o->init(&conn,&cfg);
    if (o->opendir("/",&dir)!=0) return -EIO;
    int listed=o->readdir("/",&seen,list_sink,0,&dir,0);
    int dirclosed=o->releasedir("/",&dir);
    if (listed || dirclosed || seen!=1) return -EIO;
    if (o->getattr("/fixture.bin",&st,&file) || st.st_size!=sizeof(expected)-1) return -EIO;
    if (o->open("/fixture.bin",&file)) return -EIO;
    int n=o->read("/fixture.bin",got,sizeof(got),0,&file);
    int closed=o->release("/fixture.bin",&file);
    o->destroy(state);
    if(n!=sizeof(expected)-1 || closed || memcmp(got,expected,sizeof(expected)-1)) return -EIO;
    ready();
    fprintf(stderr,"FUSE_ABI complete read-only table: init/list/open/read/release/destroy verified\n");
    fflush(stderr);
    return 0;
}
int cistanas_fuse_ro_session_314(const struct fuse_operations *input,size_t size,
                                const char *mount,int stop,void(*ready)(void)) {
    fprintf(stderr,"FUSE_ABI native-entry headers=%d.%d runtime=%d size=%zu\n",
         FUSE_MAJOR_VERSION,FUSE_MINOR_VERSION,fuse_version(),sizeof(*input));
    fflush(stderr);
    if (fuse_version()!=314 || size!=sizeof(*input) || !input || !ready
        || !input->getattr || !input->open || !input->read || !input->release
        || !input->init || !input->destroy || !input->opendir || !input->readdir
        || !input->releasedir || !input->flush || !input->access || !input->statfs || !input->fsync)
         return -EINVAL;
    if (stop==-1) return verify_no_mount(input,ready);
    if (stop<0) return -EINVAL;
    struct fuse_operations ops=*input;
    managed_init=ops.init;
    ops.init=initialize;
    char *av[]={"cistanas-managed-v8-qa","-o","ro,nodev,nosuid,noexec,attr_timeout=0"};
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
