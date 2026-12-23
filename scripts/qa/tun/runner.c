#include <jni.h>
#include <spawn.h>
#include <sys/wait.h>
#include <errno.h>
#include <unistd.h>
extern char **environ;
JNIEXPORT jint JNICALL Java_dev_orbsi_tunqa_Tunnel_run(JNIEnv *e,jclass c,jint fd,jstring binary,jstring libs,jstring home) {
    const char *exe=(*e)->GetStringUTFChars(e,binary,0), *dir=(*e)->GetStringUTFChars(e,libs,0), *cwd=(*e)->GetStringUTFChars(e,home,0);
    char *args[]={(char*)exe,(char*)dir,(char*)cwd,NULL};
    pid_t pid;
    int status,rc;
    posix_spawn_file_actions_t actions;
    rc=posix_spawn_file_actions_init(&actions);
    if(!rc){
        rc=posix_spawn_file_actions_adddup2(&actions,fd,STDIN_FILENO);
        if(!rc)rc=posix_spawn(&pid,exe,&actions,NULL,args,environ);
        posix_spawn_file_actions_destroy(&actions);
    }
    (*e)->ReleaseStringUTFChars(e,binary,exe);
    (*e)->ReleaseStringUTFChars(e,libs,dir);
    (*e)->ReleaseStringUTFChars(e,home,cwd);
    if(rc)return -100-rc;
    while(waitpid(pid,&status,0)<0)if(errno!=EINTR)return -3;
    return WIFEXITED(status)?WEXITSTATUS(status):128+WTERMSIG(status);
}
