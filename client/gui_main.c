#include "client/net_client.h"
#include "common/protocol.h"

#include <gtk/gtk.h>
#include <inttypes.h>
#include <openssl/crypto.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum {
    COL_FILE_ID = 0,
    COL_FILENAME,
    COL_SIZE,
    COL_OWNER,
    COL_PERM,
    COL_REDUNDANCY,
    NUM_FILE_COLS
};

typedef enum {
    TASK_CONNECT = 0,
    TASK_PING,
    TASK_REGISTER,
    TASK_LOGIN,
    TASK_LOGOUT,
    TASK_LIST,
    TASK_UPLOAD,
    TASK_DOWNLOAD,
    TASK_DELETE,
    TASK_SHARE,
    TASK_UNSHARE,
    TASK_FILE_INFO,
    TASK_RECOVER
} TaskKind;

typedef struct {
    PcsClient client;
    pthread_mutex_t state_lock;
    pthread_cond_t workers_done_cond;
    int active_workers;
    int shutting_down;
    int transfer_active;
    guint auto_refresh_id;

    GtkWidget *window;
    GtkWidget *stack;

    /* Login page */
    GtkWidget *entry_ip;
    GtkWidget *entry_port;
    GtkWidget *entry_user;
    GtkWidget *entry_pass;
    GtkWidget *lbl_conn_status;

    /* Dashboard page */
    GtkWidget *lbl_logged_user;
    GtkWidget *entry_dir_path;
    GtkListStore *file_store;
    GtkWidget *tree_view;
    GtkWidget *spin_file_id;

    /* Transfer / dashboard action buttons (disabled during active transfers) */
    GtkWidget *btn_list;
    GtkWidget *btn_logout;
    GtkWidget *btn_upload;
    GtkWidget *btn_download;
    GtkWidget *btn_delete;
    GtkWidget *btn_share;
    GtkWidget *btn_unshare;
    GtkWidget *btn_info;
    GtkWidget *btn_recover;

    /* Progress bar & protocol console */
    GtkWidget *progress_bar;
    GtkTextBuffer *log_buffer;
    GtkWidget *log_view;
    GtkTextMark *log_end_mark;
} AppState;

typedef struct {
    AppState *app;
    TaskKind kind;
    char host[256];
    uint16_t port;
    char username[64];
    char password[128];
    char dir_path[256];
    char filepath[1024];
    char target_user[64];
    uint32_t file_id;
    uint8_t perm;
    int silent;
} TaskArg;

typedef struct {
    AppState *app;
    TaskKind kind;
    int silent;
    int op_rc;
    PcsResponse resp;
    PcsFileEntry *list_entries;
    size_t list_count;
    int client_connected;
    int client_authenticated;
    char client_username[64];
    char info_msg[1024];
} TaskResult;

typedef struct {
    AppState *app;
    int is_upload;
    uint64_t done_bytes;
    uint64_t total_bytes;
} ProgressUpdate;

typedef struct {
    AppState *app;
    int is_upload;
} ProgressCtx;

static void launch_task(AppState *app, TaskArg *arg);
static TaskArg *alloc_task(AppState *app, TaskKind kind);

static void format_size(uint64_t bytes, char *out, size_t cap)
{
    if (bytes < 1024ULL) {
        snprintf(out, cap, "%" PRIu64 " B", bytes);
    } else if (bytes < 1024ULL * 1024ULL) {
        snprintf(out, cap, "%.1f KB", (double)bytes / 1024.0);
    } else {
        snprintf(out, cap, "%.2f MB", (double)bytes / (1024.0 * 1024.0));
    }
}

static const char *perm_to_label(uint8_t perm)
{
    switch (perm) {
    case PCS_PERM_OWNER: return "Owner";
    case PCS_PERM_RW:    return "RW";
    case PCS_PERM_READ:  return "R";
    default:             return "-";
    }
}

static const char *redundancy_to_label(uint8_t healthy_blocks)
{
    if (healthy_blocks >= 4) {
        return "4/4 OK";
    }
    if (healthy_blocks == 3) {
        return "3/4 Degraded";
    }
    return "Corrupt";
}

static void console_append(AppState *app, const char *tag_name, const char *line)
{
    if (app == NULL || app->log_buffer == NULL) {
        return;
    }

    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);

    char ts[16];
    snprintf(ts, sizeof(ts), "[%02d:%02d:%02d] ",
             tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec);

    GtkTextIter end_iter;
    gtk_text_buffer_get_end_iter(app->log_buffer, &end_iter);
    gtk_text_buffer_insert_with_tags_by_name(app->log_buffer, &end_iter,
                                             ts, -1, "info", NULL);
    gtk_text_buffer_get_end_iter(app->log_buffer, &end_iter);
    if (tag_name != NULL) {
        gtk_text_buffer_insert_with_tags_by_name(app->log_buffer, &end_iter,
                                                 line, -1, tag_name, NULL);
    } else {
        gtk_text_buffer_insert(app->log_buffer, &end_iter, line, -1);
    }
    gtk_text_buffer_get_end_iter(app->log_buffer, &end_iter);
    gtk_text_buffer_insert(app->log_buffer, &end_iter, "\n", 1);

    if (app->log_view != NULL && app->log_end_mark != NULL) {
        gtk_text_buffer_move_mark(app->log_buffer, app->log_end_mark, &end_iter);
        gtk_text_view_scroll_mark_onscreen(GTK_TEXT_VIEW(app->log_view),
                                           app->log_end_mark);
    }
}

static void console_log_response(AppState *app, const PcsResponse *resp)
{
    char line[1280];
    const char *op_name = pcsp_opcode_name(resp->req_opcode);
    const char *st_name = pcsp_status_name(resp->status);
    const char *tag = (resp->status == STATUS_OK) ? "ok" : "err";

    snprintf(line, sizeof(line), "%s -> %s (0x%04X): %s",
             op_name, st_name, (unsigned)resp->status, resp->message);
    console_append(app, tag, line);
}

static void update_status_labels(AppState *app, int connected,
                                 int authenticated, const char *username)
{
    if (connected) {
        gtk_label_set_text(GTK_LABEL(app->lbl_conn_status),
                           "Status: Conectat (TLS)");
    } else {
        gtk_label_set_text(GTK_LABEL(app->lbl_conn_status),
                           "Status: Deconectat");
    }

    if (authenticated && username[0] != '\0') {
        char buf[128];
        snprintf(buf, sizeof(buf), "Utilizator: %s", username);
        gtk_label_set_text(GTK_LABEL(app->lbl_logged_user), buf);
    } else {
        gtk_label_set_text(GTK_LABEL(app->lbl_logged_user), "Utilizator: -");
    }
}

static void set_transfer_buttons_sensitive(AppState *app, gboolean sensitive)
{
    GtkWidget *btns[] = {
        app->btn_list,
        app->btn_logout,
        app->btn_upload,
        app->btn_download,
        app->btn_delete,
        app->btn_share,
        app->btn_unshare,
        app->btn_info,
        app->btn_recover
    };
    for (size_t i = 0; i < sizeof(btns) / sizeof(btns[0]); i++) {
        if (btns[i] != NULL) {
            gtk_widget_set_sensitive(btns[i], sensitive);
        }
    }
}

static void populate_file_table(AppState *app, const PcsFileEntry *entries,
                                size_t count)
{
    GtkTreeSelection *sel =
        gtk_tree_view_get_selection(GTK_TREE_VIEW(app->tree_view));
    GtkTreeModel *model = NULL;
    GtkTreeIter sel_iter;
    int has_sel = 0;
    guint selected_id = 0;

    if (sel != NULL && gtk_tree_selection_get_selected(sel, &model, &sel_iter)) {
        gtk_tree_model_get(model, &sel_iter, COL_FILE_ID, &selected_id, -1);
        has_sel = 1;
    }

    gtk_list_store_clear(app->file_store);
    for (size_t i = 0; i < count; i++) {
        char size_str[64];
        format_size(entries[i].size, size_str, sizeof(size_str));

        GtkTreeIter iter;
        gtk_list_store_append(app->file_store, &iter);
        gtk_list_store_set(app->file_store, &iter,
                           COL_FILE_ID, (guint)entries[i].file_id,
                           COL_FILENAME, entries[i].filename,
                           COL_SIZE, size_str,
                           COL_OWNER, entries[i].owner,
                           COL_PERM, perm_to_label(entries[i].perm),
                           COL_REDUNDANCY,
                           redundancy_to_label(entries[i].healthy_blocks),
                           -1);

        if (has_sel && sel != NULL && (guint)entries[i].file_id == selected_id) {
            gtk_tree_selection_select_iter(sel, &iter);
        }
    }
}

static void trigger_list_refresh_ex(AppState *app, int silent)
{
    const char *dir = gtk_entry_get_text(GTK_ENTRY(app->entry_dir_path));
    if (dir == NULL || dir[0] == '\0') {
        dir = "/";
    }

    TaskArg *arg = alloc_task(app, TASK_LIST);
    if (arg == NULL) {
        return;
    }
    arg->silent = silent;
    snprintf(arg->dir_path, sizeof(arg->dir_path), "%s", dir);
    launch_task(app, arg);
}

static void trigger_list_refresh(AppState *app)
{
    trigger_list_refresh_ex(app, 0);
}

static void stop_auto_refresh(AppState *app)
{
    if (app->auto_refresh_id != 0) {
        g_source_remove(app->auto_refresh_id);
        app->auto_refresh_id = 0;
    }
}

static gboolean on_auto_refresh_tick(gpointer data)
{
    AppState *app = (AppState *)data;

    pthread_mutex_lock(&app->state_lock);
    int shutting_down = app->shutting_down;
    int active_workers = app->active_workers;
    pthread_mutex_unlock(&app->state_lock);

    if (shutting_down) {
        app->auto_refresh_id = 0;
        return G_SOURCE_REMOVE;
    }

    pthread_mutex_lock(&app->client.lock);
    int connected = app->client.connected;
    int authenticated = app->client.authenticated;
    pthread_mutex_unlock(&app->client.lock);

    if (!connected || !authenticated) {
        app->auto_refresh_id = 0;
        return G_SOURCE_REMOVE;
    }

    if (app->transfer_active || active_workers > 0) {
        return G_SOURCE_CONTINUE;
    }

    trigger_list_refresh_ex(app, 1);
    return G_SOURCE_CONTINUE;
}

static void start_auto_refresh(AppState *app)
{
    if (app->auto_refresh_id == 0) {
        app->auto_refresh_id =
            g_timeout_add_seconds(3, on_auto_refresh_tick, app);
    }
}

static gboolean on_progress_update(gpointer data)
{
    ProgressUpdate *upd = (ProgressUpdate *)data;
    AppState *app = upd->app;

    pthread_mutex_lock(&app->state_lock);
    int shutting_down = app->shutting_down;
    pthread_mutex_unlock(&app->state_lock);

    if (!shutting_down && app->progress_bar != NULL) {
        gdouble frac = 0.0;
        if (upd->total_bytes > 0) {
            frac = (gdouble)upd->done_bytes / (gdouble)upd->total_bytes;
            if (frac < 0.0) {
                frac = 0.0;
            } else if (frac > 1.0) {
                frac = 1.0;
            }
        } else {
            frac = 1.0;
        }

        char done_str[32];
        char total_str[32];
        format_size(upd->done_bytes, done_str, sizeof(done_str));
        format_size(upd->total_bytes, total_str, sizeof(total_str));

        char label[128];
        snprintf(label, sizeof(label), "%s: %s / %s (%.0f%%)",
                 upd->is_upload ? "Upload" : "Download",
                 done_str, total_str, frac * 100.0);

        gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(app->progress_bar), frac);
        gtk_progress_bar_set_text(GTK_PROGRESS_BAR(app->progress_bar), label);
    }

    free(upd);
    return G_SOURCE_REMOVE;
}

static void worker_progress_cb(uint64_t done_bytes, uint64_t total_bytes,
                               void *user_data)
{
    ProgressCtx *pctx = (ProgressCtx *)user_data;
    if (pctx == NULL || pctx->app == NULL) {
        return;
    }

    pthread_mutex_lock(&pctx->app->state_lock);
    int shutting_down = pctx->app->shutting_down;
    pthread_mutex_unlock(&pctx->app->state_lock);
    if (shutting_down) {
        return;
    }

    ProgressUpdate *upd = calloc(1, sizeof(*upd));
    if (upd == NULL) {
        return;
    }
    upd->app = pctx->app;
    upd->is_upload = pctx->is_upload;
    upd->done_bytes = done_bytes;
    upd->total_bytes = total_bytes;
    g_idle_add(on_progress_update, upd);
}

static gboolean on_task_complete(gpointer data)
{
    TaskResult *res = (TaskResult *)data;
    AppState *app = res->app;

    pthread_mutex_lock(&app->state_lock);
    int shutting_down = app->shutting_down;
    pthread_mutex_unlock(&app->state_lock);

    if (shutting_down) {
        free(res->list_entries);
        free(res);
        return G_SOURCE_REMOVE;
    }

    if (res->kind == TASK_UPLOAD || res->kind == TASK_DOWNLOAD) {
        app->transfer_active = 0;
        set_transfer_buttons_sensitive(app, TRUE);

        if (res->op_rc == 0 && res->resp.status == STATUS_OK) {
            gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(app->progress_bar),
                                          1.0);
            gtk_progress_bar_set_text(GTK_PROGRESS_BAR(app->progress_bar),
                                      (res->kind == TASK_UPLOAD)
                                          ? "Upload complet (100%)"
                                          : "Download complet (100%)");
        } else {
            gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(app->progress_bar),
                                          0.0);
            gtk_progress_bar_set_text(GTK_PROGRESS_BAR(app->progress_bar),
                                      "Transfer esuat");
        }
    }

    if (res->kind == TASK_CONNECT) {
        const char *tag = (res->op_rc == 0) ? "ok" : "err";
        console_append(app, tag, res->info_msg);
    } else if ((!res->silent || res->resp.status != STATUS_OK) &&
               (res->resp.req_opcode != 0 || res->resp.message[0] != '\0')) {
        console_log_response(app, &res->resp);
    }

    update_status_labels(app, res->client_connected,
                         res->client_authenticated, res->client_username);

    if (!res->client_connected || !res->client_authenticated) {
        stop_auto_refresh(app);
        gtk_list_store_clear(app->file_store);
        const char *cur_page =
            gtk_stack_get_visible_child_name(GTK_STACK(app->stack));
        if (cur_page != NULL && strcmp(cur_page, "dashboard") == 0) {
            gtk_stack_set_visible_child_name(GTK_STACK(app->stack), "login");
        }
    }

    if (res->kind == TASK_LOGIN && res->resp.status == STATUS_OK &&
        res->client_authenticated) {
        gtk_stack_set_visible_child_name(GTK_STACK(app->stack), "dashboard");
        start_auto_refresh(app);
        trigger_list_refresh(app);
    } else if (res->kind == TASK_LOGOUT && res->resp.status == STATUS_OK) {
        stop_auto_refresh(app);
        gtk_list_store_clear(app->file_store);
        gtk_stack_set_visible_child_name(GTK_STACK(app->stack), "login");
    } else if (res->kind == TASK_LIST && res->resp.status == STATUS_OK) {
        populate_file_table(app, res->list_entries, res->list_count);
    } else if (res->kind == TASK_UPLOAD && res->resp.status == STATUS_OK) {
        if (res->resp.extra_u32 > 0) {
            gtk_spin_button_set_value(GTK_SPIN_BUTTON(app->spin_file_id),
                                      (gdouble)res->resp.extra_u32);
        }
        trigger_list_refresh(app);
    } else if ((res->kind == TASK_DELETE || res->kind == TASK_SHARE ||
                res->kind == TASK_UNSHARE || res->kind == TASK_RECOVER) &&
               res->resp.status == STATUS_OK) {
        trigger_list_refresh(app);
    }

    free(res->list_entries);
    free(res);
    return G_SOURCE_REMOVE;
}

static void *worker_thread_fn(void *arg_ptr)
{
    TaskArg *arg = (TaskArg *)arg_ptr;
    AppState *app = arg->app;

    TaskResult *res = calloc(1, sizeof(*res));
    if (res != NULL) {
        res->app = app;
        res->kind = arg->kind;
        res->silent = arg->silent;

        switch (arg->kind) {
        case TASK_CONNECT:
            res->op_rc = pcs_client_connect(&app->client, arg->host, arg->port);
            if (res->op_rc == 0) {
                snprintf(res->info_msg, sizeof(res->info_msg),
                         "CONNECT -> STATUS_OK (0x0000): Conectat TLS la %.200s:%u",
                         arg->host, (unsigned)arg->port);
            } else {
                char err_detail[512];
                pthread_mutex_lock(&app->client.lock);
                snprintf(err_detail, sizeof(err_detail), "%s",
                         app->client.last_error);
                pthread_mutex_unlock(&app->client.lock);
                snprintf(res->info_msg, sizeof(res->info_msg),
                         "CONNECT -> ERR_INTERNAL (0x0500): %s",
                         (err_detail[0] != '\0')
                             ? err_detail
                             : "Nu s-a putut conecta TLS la server");
            }
            break;

        case TASK_PING:
            res->op_rc = pcs_cmd_ping(&app->client, &res->resp);
            break;

        case TASK_REGISTER:
            res->op_rc = pcs_cmd_register(&app->client, arg->username,
                                          arg->password, &res->resp);
            OPENSSL_cleanse(arg->password, sizeof(arg->password));
            break;

        case TASK_LOGIN:
            res->op_rc = pcs_cmd_login(&app->client, arg->username,
                                       arg->password, &res->resp);
            OPENSSL_cleanse(arg->password, sizeof(arg->password));
            break;

        case TASK_LOGOUT:
            res->op_rc = pcs_cmd_logout(&app->client, &res->resp);
            break;

        case TASK_LIST:
            res->op_rc = pcs_cmd_list(&app->client, arg->dir_path,
                                      &res->list_entries, &res->list_count,
                                      &res->resp);
            break;

        case TASK_UPLOAD: {
            ProgressCtx pctx = { .app = app, .is_upload = 1 };
            res->op_rc = pcs_upload_file(&app->client, arg->filepath,
                                         worker_progress_cb, &pctx,
                                         &res->resp);
            break;
        }

        case TASK_DOWNLOAD: {
            ProgressCtx pctx = { .app = app, .is_upload = 0 };
            res->op_rc = pcs_download_file(&app->client, arg->file_id,
                                           arg->filepath,
                                           worker_progress_cb, &pctx,
                                           &res->resp);
            break;
        }

        case TASK_DELETE:
            res->op_rc = pcs_cmd_delete(&app->client, arg->file_id,
                                        &res->resp);
            break;

        case TASK_SHARE:
            res->op_rc = pcs_cmd_share(&app->client, arg->file_id,
                                       arg->target_user, arg->perm,
                                       &res->resp);
            break;

        case TASK_UNSHARE:
            res->op_rc = pcs_cmd_unshare(&app->client, arg->file_id,
                                         arg->target_user, &res->resp);
            break;

        case TASK_FILE_INFO:
            res->op_rc = pcs_cmd_file_info(&app->client, arg->file_id,
                                           &res->resp);
            break;

        case TASK_RECOVER:
            res->op_rc = pcs_cmd_recover(&app->client, arg->file_id,
                                         &res->resp);
            break;
        }

        pthread_mutex_lock(&app->client.lock);
        res->client_connected = app->client.connected;
        res->client_authenticated = app->client.authenticated;
        snprintf(res->client_username, sizeof(res->client_username),
                 "%s", app->client.username);
        pthread_mutex_unlock(&app->client.lock);
    }

    OPENSSL_cleanse(arg->password, sizeof(arg->password));
    free(arg);

    pthread_mutex_lock(&app->state_lock);
    if (res != NULL && !app->shutting_down) {
        g_idle_add(on_task_complete, res);
        res = NULL;
    }
    app->active_workers--;
    if (app->active_workers == 0) {
        pthread_cond_broadcast(&app->workers_done_cond);
    }
    pthread_mutex_unlock(&app->state_lock);

    if (res != NULL) {
        free(res->list_entries);
        free(res);
    }
    return NULL;
}

static void launch_task(AppState *app, TaskArg *arg)
{
    int is_transfer = (arg->kind == TASK_UPLOAD || arg->kind == TASK_DOWNLOAD);

    pthread_mutex_lock(&app->state_lock);
    if (app->shutting_down) {
        pthread_mutex_unlock(&app->state_lock);
        OPENSSL_cleanse(arg->password, sizeof(arg->password));
        free(arg);
        return;
    }
    app->active_workers++;
    pthread_mutex_unlock(&app->state_lock);

    pthread_t tid;
    int rc = pthread_create(&tid, NULL, worker_thread_fn, arg);
    if (rc != 0) {
        pthread_mutex_lock(&app->state_lock);
        app->active_workers--;
        if (app->active_workers == 0) {
            pthread_cond_broadcast(&app->workers_done_cond);
        }
        pthread_mutex_unlock(&app->state_lock);
        OPENSSL_cleanse(arg->password, sizeof(arg->password));
        free(arg);
        if (is_transfer) {
            app->transfer_active = 0;
            set_transfer_buttons_sensitive(app, TRUE);
        }
        console_append(app, "err",
                       "Eroare interna: pthread_create a esuat");
        return;
    }
    pthread_detach(tid);
}

static TaskArg *alloc_task(AppState *app, TaskKind kind)
{
    TaskArg *arg = calloc(1, sizeof(*arg));
    if (arg == NULL) {
        console_append(app, "err", "Eroare interna: alocare memorie task");
        return NULL;
    }
    arg->app = app;
    arg->kind = kind;
    return arg;
}

static uint32_t get_target_file_id(AppState *app)
{
    gint val = gtk_spin_button_get_value_as_int(
        GTK_SPIN_BUTTON(app->spin_file_id));
    return (val >= 0) ? (uint32_t)val : 0;
}

static int find_filename_for_id(AppState *app, uint32_t file_id,
                                char *out_name, size_t cap)
{
    GtkTreeSelection *sel =
        gtk_tree_view_get_selection(GTK_TREE_VIEW(app->tree_view));
    GtkTreeModel *model = NULL;
    GtkTreeIter iter;

    if (gtk_tree_selection_get_selected(sel, &model, &iter)) {
        guint row_id = 0;
        gchar *fname = NULL;
        gtk_tree_model_get(model, &iter,
                           COL_FILE_ID, &row_id,
                           COL_FILENAME, &fname, -1);
        if ((uint32_t)row_id == file_id && fname != NULL && fname[0] != '\0') {
            snprintf(out_name, cap, "%s", fname);
            g_free(fname);
            return 1;
        }
        g_free(fname);
    }

    model = GTK_TREE_MODEL(app->file_store);
    gboolean valid = gtk_tree_model_get_iter_first(model, &iter);
    while (valid) {
        guint row_id = 0;
        gchar *fname = NULL;
        gtk_tree_model_get(model, &iter,
                           COL_FILE_ID, &row_id,
                           COL_FILENAME, &fname, -1);
        if ((uint32_t)row_id == file_id && fname != NULL && fname[0] != '\0') {
            snprintf(out_name, cap, "%s", fname);
            g_free(fname);
            return 1;
        }
        g_free(fname);
        valid = gtk_tree_model_iter_next(model, &iter);
    }
    return 0;
}

static void on_connect_clicked(GtkButton *btn, gpointer data)
{
    (void)btn;
    AppState *app = (AppState *)data;

    const char *ip = gtk_entry_get_text(GTK_ENTRY(app->entry_ip));
    const char *port_str = gtk_entry_get_text(GTK_ENTRY(app->entry_port));

    char *endptr = NULL;
    long port_val = strtol(port_str, &endptr, 10);
    if (port_str[0] == '\0' || *endptr != '\0' ||
        port_val <= 0 || port_val > 65535) {
        console_append(app, "err",
                       "CONNECT -> ERR_BAD_PARAMS (0x0102): Port invalid (1..65535)");
        return;
    }

    TaskArg *arg = alloc_task(app, TASK_CONNECT);
    if (arg == NULL) {
        return;
    }
    snprintf(arg->host, sizeof(arg->host), "%s", ip);
    arg->port = (uint16_t)port_val;
    launch_task(app, arg);
}

static void on_ping_clicked(GtkButton *btn, gpointer data)
{
    (void)btn;
    AppState *app = (AppState *)data;
    TaskArg *arg = alloc_task(app, TASK_PING);
    if (arg != NULL) {
        launch_task(app, arg);
    }
}

static void on_auth_clicked(AppState *app, TaskKind kind)
{
    const char *user = gtk_entry_get_text(GTK_ENTRY(app->entry_user));
    const char *pass = gtk_entry_get_text(GTK_ENTRY(app->entry_pass));

    TaskArg *arg = alloc_task(app, kind);
    if (arg == NULL) {
        return;
    }
    snprintf(arg->username, sizeof(arg->username), "%s", user);
    snprintf(arg->password, sizeof(arg->password), "%s", pass);
    launch_task(app, arg);
}

static void on_login_clicked(GtkButton *btn, gpointer data)
{
    (void)btn;
    on_auth_clicked((AppState *)data, TASK_LOGIN);
}

static void on_register_clicked(GtkButton *btn, gpointer data)
{
    (void)btn;
    on_auth_clicked((AppState *)data, TASK_REGISTER);
}

static void on_test_unauth_list_clicked(GtkButton *btn, gpointer data)
{
    (void)btn;
    AppState *app = (AppState *)data;
    TaskArg *arg = alloc_task(app, TASK_LIST);
    if (arg == NULL) {
        return;
    }
    snprintf(arg->dir_path, sizeof(arg->dir_path), "/");
    launch_task(app, arg);
}

static void on_logout_clicked(GtkButton *btn, gpointer data)
{
    (void)btn;
    AppState *app = (AppState *)data;
    if (app->transfer_active) {
        return;
    }
    TaskArg *arg = alloc_task(app, TASK_LOGOUT);
    if (arg != NULL) {
        launch_task(app, arg);
    }
}

static void on_list_clicked(GtkButton *btn, gpointer data)
{
    (void)btn;
    AppState *app = (AppState *)data;
    if (app->transfer_active) {
        return;
    }
    trigger_list_refresh(app);
}

static void on_upload_clicked(GtkButton *btn, gpointer data)
{
    (void)btn;
    AppState *app = (AppState *)data;
    if (app->transfer_active) {
        return;
    }

    GtkWidget *dialog = gtk_file_chooser_dialog_new(
        "Alege fisier pentru Upload",
        GTK_WINDOW(app->window),
        GTK_FILE_CHOOSER_ACTION_OPEN,
        "_Cancel", GTK_RESPONSE_CANCEL,
        "_Open", GTK_RESPONSE_ACCEPT,
        NULL);

    if (gtk_dialog_run(GTK_DIALOG(dialog)) == GTK_RESPONSE_ACCEPT) {
        char *chosen = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(dialog));
        if (chosen != NULL) {
            TaskArg *arg = alloc_task(app, TASK_UPLOAD);
            if (arg != NULL) {
                snprintf(arg->filepath, sizeof(arg->filepath), "%s", chosen);
                app->transfer_active = 1;
                set_transfer_buttons_sensitive(app, FALSE);
                gtk_progress_bar_set_fraction(
                    GTK_PROGRESS_BAR(app->progress_bar), 0.0);
                gtk_progress_bar_set_text(
                    GTK_PROGRESS_BAR(app->progress_bar), "Upload: pregatire...");
                launch_task(app, arg);
            }
            g_free(chosen);
        }
    }

    gtk_widget_destroy(dialog);
}

static void on_download_clicked(GtkButton *btn, gpointer data)
{
    (void)btn;
    AppState *app = (AppState *)data;
    if (app->transfer_active) {
        return;
    }

    uint32_t file_id = get_target_file_id(app);
    if (file_id == 0) {
        console_append(app, "err",
                       "CMD_DOWNLOAD_INIT -> ERR_BAD_PARAMS (0x0102): Selecteaza un File ID > 0");
        return;
    }

    GtkWidget *dialog = gtk_file_chooser_dialog_new(
        "Salveaza fisierul descarcat",
        GTK_WINDOW(app->window),
        GTK_FILE_CHOOSER_ACTION_SAVE,
        "_Cancel", GTK_RESPONSE_CANCEL,
        "_Save", GTK_RESPONSE_ACCEPT,
        NULL);
    gtk_file_chooser_set_do_overwrite_confirmation(
        GTK_FILE_CHOOSER(dialog), TRUE);

    char suggested_name[256];
    if (find_filename_for_id(app, file_id, suggested_name,
                             sizeof(suggested_name))) {
        gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(dialog),
                                          suggested_name);
    } else {
        snprintf(suggested_name, sizeof(suggested_name),
                 "file_%" PRIu32 ".bin", file_id);
        gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(dialog),
                                          suggested_name);
    }

    if (gtk_dialog_run(GTK_DIALOG(dialog)) == GTK_RESPONSE_ACCEPT) {
        char *save_path =
            gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(dialog));
        if (save_path != NULL) {
            TaskArg *arg = alloc_task(app, TASK_DOWNLOAD);
            if (arg != NULL) {
                arg->file_id = file_id;
                snprintf(arg->filepath, sizeof(arg->filepath), "%s", save_path);
                app->transfer_active = 1;
                set_transfer_buttons_sensitive(app, FALSE);
                gtk_progress_bar_set_fraction(
                    GTK_PROGRESS_BAR(app->progress_bar), 0.0);
                gtk_progress_bar_set_text(
                    GTK_PROGRESS_BAR(app->progress_bar),
                    "Download: pregatire...");
                launch_task(app, arg);
            }
            g_free(save_path);
        }
    }

    gtk_widget_destroy(dialog);
}

static void launch_file_id_task(AppState *app, TaskKind kind)
{
    if (app->transfer_active) {
        return;
    }
    TaskArg *arg = alloc_task(app, kind);
    if (arg == NULL) {
        return;
    }
    arg->file_id = get_target_file_id(app);
    launch_task(app, arg);
}

static void on_delete_clicked(GtkButton *btn, gpointer data)
{
    (void)btn;
    launch_file_id_task((AppState *)data, TASK_DELETE);
}

static void on_file_info_clicked(GtkButton *btn, gpointer data)
{
    (void)btn;
    launch_file_id_task((AppState *)data, TASK_FILE_INFO);
}

static void on_recover_clicked(GtkButton *btn, gpointer data)
{
    (void)btn;
    launch_file_id_task((AppState *)data, TASK_RECOVER);
}

static void run_share_dialog(AppState *app, int is_share)
{
    if (app->transfer_active) {
        return;
    }

    uint32_t file_id = get_target_file_id(app);
    const char *title = is_share ? "Share File (CMD_SHARE)"
                                 : "Unshare File (CMD_UNSHARE)";

    GtkWidget *dialog = gtk_dialog_new_with_buttons(
        title,
        GTK_WINDOW(app->window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        "_Cancel", GTK_RESPONSE_CANCEL,
        "_OK", GTK_RESPONSE_ACCEPT,
        NULL);

    GtkWidget *content = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    gtk_container_set_border_width(GTK_CONTAINER(content), 12);

    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 8);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 8);
    gtk_box_pack_start(GTK_BOX(content), grid, TRUE, TRUE, 0);

    char id_buf[64];
    snprintf(id_buf, sizeof(id_buf), "%" PRIu32, file_id);

    GtkWidget *lbl_id_title = gtk_label_new("File ID:");
    gtk_widget_set_halign(lbl_id_title, GTK_ALIGN_START);
    GtkWidget *lbl_id_val = gtk_label_new(id_buf);
    gtk_widget_set_halign(lbl_id_val, GTK_ALIGN_START);

    GtkWidget *lbl_user = gtk_label_new("Target User:");
    gtk_widget_set_halign(lbl_user, GTK_ALIGN_START);
    GtkWidget *entry_target = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(entry_target), "ex: ion");

    gtk_grid_attach(GTK_GRID(grid), lbl_id_title, 0, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), lbl_id_val, 1, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), lbl_user, 0, 1, 1, 1);
    gtk_grid_attach(GTK_GRID(grid), entry_target, 1, 1, 1, 1);

    GtkWidget *combo_perm = NULL;
    if (is_share) {
        GtkWidget *lbl_perm = gtk_label_new("Permisiune:");
        gtk_widget_set_halign(lbl_perm, GTK_ALIGN_START);
        combo_perm = gtk_combo_box_text_new();
        gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(combo_perm),
                                       "R (Read-Only)");
        gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(combo_perm),
                                       "RW (Read-Write)");
        gtk_combo_box_set_active(GTK_COMBO_BOX(combo_perm), 0);

        gtk_grid_attach(GTK_GRID(grid), lbl_perm, 0, 2, 1, 1);
        gtk_grid_attach(GTK_GRID(grid), combo_perm, 1, 2, 1, 1);
    }

    gtk_widget_show_all(dialog);

    if (gtk_dialog_run(GTK_DIALOG(dialog)) == GTK_RESPONSE_ACCEPT) {
        const char *target = gtk_entry_get_text(GTK_ENTRY(entry_target));
        TaskArg *arg = alloc_task(app, is_share ? TASK_SHARE : TASK_UNSHARE);
        if (arg != NULL) {
            arg->file_id = file_id;
            snprintf(arg->target_user, sizeof(arg->target_user), "%s", target);
            if (is_share) {
                gint idx = gtk_combo_box_get_active(GTK_COMBO_BOX(combo_perm));
                arg->perm = (idx == 1) ? PCS_PERM_RW : PCS_PERM_READ;
            }
            launch_task(app, arg);
        }
    }

    gtk_widget_destroy(dialog);
}

static void on_share_clicked(GtkButton *btn, gpointer data)
{
    (void)btn;
    run_share_dialog((AppState *)data, 1);
}

static void on_unshare_clicked(GtkButton *btn, gpointer data)
{
    (void)btn;
    run_share_dialog((AppState *)data, 0);
}

static void on_tree_selection_changed(GtkTreeSelection *sel, gpointer data)
{
    AppState *app = (AppState *)data;
    GtkTreeModel *model = NULL;
    GtkTreeIter iter;

    if (gtk_tree_selection_get_selected(sel, &model, &iter)) {
        guint file_id = 0;
        gtk_tree_model_get(model, &iter, COL_FILE_ID, &file_id, -1);
        gtk_spin_button_set_value(GTK_SPIN_BUTTON(app->spin_file_id),
                                  (gdouble)file_id);
    }
}

static void on_clear_log_clicked(GtkButton *btn, gpointer data)
{
    (void)btn;
    AppState *app = (AppState *)data;
    gtk_text_buffer_set_text(app->log_buffer, "", 0);
}

static void on_window_destroy(GtkWidget *widget, gpointer data)
{
    (void)widget;
    AppState *app = (AppState *)data;

    stop_auto_refresh(app);

    pthread_mutex_lock(&app->state_lock);
    app->shutting_down = 1;
    pthread_mutex_unlock(&app->state_lock);

    gtk_main_quit();
}

static GtkWidget *build_login_page(AppState *app)
{
    GtkWidget *outer = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_container_set_border_width(GTK_CONTAINER(outer), 24);
    gtk_widget_set_halign(outer, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(outer, GTK_ALIGN_CENTER);

    GtkWidget *title = gtk_label_new(NULL);
    gtk_label_set_markup(
        GTK_LABEL(title),
        "<span size='large' weight='bold'>Personal Cloud Storage — Autentificare (TLS)</span>");
    gtk_box_pack_start(GTK_BOX(outer), title, FALSE, FALSE, 4);

    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 8);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 12);
    gtk_box_pack_start(GTK_BOX(outer), grid, FALSE, FALSE, 0);

    app->entry_ip = gtk_entry_new();
    gtk_entry_set_text(GTK_ENTRY(app->entry_ip), "127.0.0.1");
    gtk_entry_set_width_chars(GTK_ENTRY(app->entry_ip), 24);

    app->entry_port = gtk_entry_new();
    gtk_entry_set_text(GTK_ENTRY(app->entry_port), "8080");

    app->entry_user = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(app->entry_user), "ex: ana");

    app->entry_pass = gtk_entry_new();
    gtk_entry_set_visibility(GTK_ENTRY(app->entry_pass), FALSE);
    gtk_entry_set_placeholder_text(GTK_ENTRY(app->entry_pass), "minim 8 caractere");

    const char *labels[] = {"Server IP:", "Port:", "Username:", "Password:"};
    GtkWidget *entries[] = {
        app->entry_ip, app->entry_port, app->entry_user, app->entry_pass
    };
    for (int i = 0; i < 4; i++) {
        GtkWidget *lbl = gtk_label_new(labels[i]);
        gtk_widget_set_halign(lbl, GTK_ALIGN_END);
        gtk_grid_attach(GTK_GRID(grid), lbl, 0, i, 1, 1);
        gtk_grid_attach(GTK_GRID(grid), entries[i], 1, i, 1, 1);
    }

    GtkWidget *btn_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(btn_box, GTK_ALIGN_CENTER);
    gtk_box_pack_start(GTK_BOX(outer), btn_box, FALSE, FALSE, 4);

    GtkWidget *btn_connect = gtk_button_new_with_label("Connect");
    GtkWidget *btn_ping = gtk_button_new_with_label("Ping");
    GtkWidget *btn_login = gtk_button_new_with_label("Login");
    GtkWidget *btn_register = gtk_button_new_with_label("Register");

    g_signal_connect(btn_connect, "clicked", G_CALLBACK(on_connect_clicked), app);
    g_signal_connect(btn_ping, "clicked", G_CALLBACK(on_ping_clicked), app);
    g_signal_connect(btn_login, "clicked", G_CALLBACK(on_login_clicked), app);
    g_signal_connect(btn_register, "clicked", G_CALLBACK(on_register_clicked), app);

    gtk_box_pack_start(GTK_BOX(btn_box), btn_connect, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(btn_box), btn_ping, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(btn_box), btn_login, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(btn_box), btn_register, FALSE, FALSE, 0);

    GtkWidget *btn_test_unauth =
        gtk_button_new_with_label("Test CMD_LIST (fara Login)");
    gtk_widget_set_halign(btn_test_unauth, GTK_ALIGN_CENTER);
    g_signal_connect(btn_test_unauth, "clicked",
                     G_CALLBACK(on_test_unauth_list_clicked), app);
    gtk_box_pack_start(GTK_BOX(outer), btn_test_unauth, FALSE, FALSE, 0);

    app->lbl_conn_status = gtk_label_new("Status: Deconectat");
    gtk_box_pack_start(GTK_BOX(outer), app->lbl_conn_status, FALSE, FALSE, 4);

    return outer;
}

static void add_text_column(GtkTreeView *view, const char *title, int col_id)
{
    GtkCellRenderer *renderer = gtk_cell_renderer_text_new();
    GtkTreeViewColumn *col = gtk_tree_view_column_new_with_attributes(
        title, renderer, "text", col_id, NULL);
    gtk_tree_view_column_set_resizable(col, TRUE);
    gtk_tree_view_append_column(view, col);
}

static GtkWidget *build_dashboard_page(AppState *app)
{
    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_container_set_border_width(GTK_CONTAINER(vbox), 8);

    /* Top bar */
    GtkWidget *top_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_pack_start(GTK_BOX(vbox), top_bar, FALSE, FALSE, 0);

    app->lbl_logged_user = gtk_label_new("Utilizator: -");
    gtk_box_pack_start(GTK_BOX(top_bar), app->lbl_logged_user, FALSE, FALSE, 4);

    GtkWidget *lbl_dir = gtk_label_new("Directory Path:");
    gtk_box_pack_start(GTK_BOX(top_bar), lbl_dir, FALSE, FALSE, 0);

    app->entry_dir_path = gtk_entry_new();
    gtk_entry_set_text(GTK_ENTRY(app->entry_dir_path), "/");
    gtk_box_pack_start(GTK_BOX(top_bar), app->entry_dir_path, TRUE, TRUE, 0);

    app->btn_list = gtk_button_new_with_label("List Files");
    GtkWidget *btn_ping = gtk_button_new_with_label("Ping");
    app->btn_logout = gtk_button_new_with_label("Logout");

    g_signal_connect(app->btn_list, "clicked", G_CALLBACK(on_list_clicked), app);
    g_signal_connect(btn_ping, "clicked", G_CALLBACK(on_ping_clicked), app);
    g_signal_connect(app->btn_logout, "clicked", G_CALLBACK(on_logout_clicked), app);

    gtk_box_pack_start(GTK_BOX(top_bar), app->btn_list, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(top_bar), btn_ping, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(top_bar), app->btn_logout, FALSE, FALSE, 0);

    /* Central file table (no hardcoded demo rows) */
    app->file_store = gtk_list_store_new(NUM_FILE_COLS,
                                         G_TYPE_UINT,
                                         G_TYPE_STRING,
                                         G_TYPE_STRING,
                                         G_TYPE_STRING,
                                         G_TYPE_STRING,
                                         G_TYPE_STRING);

    app->tree_view =
        gtk_tree_view_new_with_model(GTK_TREE_MODEL(app->file_store));
    g_object_unref(app->file_store);

    add_text_column(GTK_TREE_VIEW(app->tree_view), "ID", COL_FILE_ID);
    add_text_column(GTK_TREE_VIEW(app->tree_view), "Nume fisier", COL_FILENAME);
    add_text_column(GTK_TREE_VIEW(app->tree_view), "Dimensiune", COL_SIZE);
    add_text_column(GTK_TREE_VIEW(app->tree_view), "Proprietar", COL_OWNER);
    add_text_column(GTK_TREE_VIEW(app->tree_view), "Permisiuni", COL_PERM);
    add_text_column(GTK_TREE_VIEW(app->tree_view), "Redundanta", COL_REDUNDANCY);

    GtkTreeSelection *sel =
        gtk_tree_view_get_selection(GTK_TREE_VIEW(app->tree_view));
    g_signal_connect(sel, "changed",
                     G_CALLBACK(on_tree_selection_changed), app);

    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),
                                   GTK_POLICY_AUTOMATIC,
                                   GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_shadow_type(GTK_SCROLLED_WINDOW(scroll),
                                        GTK_SHADOW_IN);
    gtk_container_add(GTK_CONTAINER(scroll), app->tree_view);
    gtk_box_pack_start(GTK_BOX(vbox), scroll, TRUE, TRUE, 0);

    /* Target File ID + Action buttons */
    GtkWidget *action_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_pack_start(GTK_BOX(vbox), action_bar, FALSE, FALSE, 0);

    GtkWidget *lbl_fid = gtk_label_new("Target File ID:");
    gtk_box_pack_start(GTK_BOX(action_bar), lbl_fid, FALSE, FALSE, 0);

    app->spin_file_id = gtk_spin_button_new_with_range(0.0, 1000000000.0, 1.0);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(app->spin_file_id), 1.0);
    gtk_spin_button_set_digits(GTK_SPIN_BUTTON(app->spin_file_id), 0);
    gtk_box_pack_start(GTK_BOX(action_bar), app->spin_file_id, FALSE, FALSE, 4);

    app->btn_upload = gtk_button_new_with_label("Upload File");
    app->btn_download = gtk_button_new_with_label("Download");
    app->btn_delete = gtk_button_new_with_label("Delete");
    app->btn_share = gtk_button_new_with_label("Share");
    app->btn_unshare = gtk_button_new_with_label("Unshare");
    app->btn_info = gtk_button_new_with_label("File Info");
    app->btn_recover = gtk_button_new_with_label("Recover (XOR)");

    g_signal_connect(app->btn_upload, "clicked", G_CALLBACK(on_upload_clicked), app);
    g_signal_connect(app->btn_download, "clicked", G_CALLBACK(on_download_clicked), app);
    g_signal_connect(app->btn_delete, "clicked", G_CALLBACK(on_delete_clicked), app);
    g_signal_connect(app->btn_share, "clicked", G_CALLBACK(on_share_clicked), app);
    g_signal_connect(app->btn_unshare, "clicked", G_CALLBACK(on_unshare_clicked), app);
    g_signal_connect(app->btn_info, "clicked", G_CALLBACK(on_file_info_clicked), app);
    g_signal_connect(app->btn_recover, "clicked", G_CALLBACK(on_recover_clicked), app);

    gtk_box_pack_start(GTK_BOX(action_bar), app->btn_upload, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(action_bar), app->btn_download, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(action_bar), app->btn_delete, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(action_bar), app->btn_share, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(action_bar), app->btn_unshare, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(action_bar), app->btn_info, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(action_bar), app->btn_recover, FALSE, FALSE, 0);

    return vbox;
}

static GtkWidget *build_console_pane(AppState *app)
{
    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);

    /* Transfer progress bar directly above Protocol Console */
    app->progress_bar = gtk_progress_bar_new();
    gtk_progress_bar_set_show_text(GTK_PROGRESS_BAR(app->progress_bar), TRUE);
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(app->progress_bar), 0.0);
    gtk_progress_bar_set_text(GTK_PROGRESS_BAR(app->progress_bar),
                              "Transfer: Inactiv");
    gtk_box_pack_start(GTK_BOX(vbox), app->progress_bar, FALSE, FALSE, 2);

    GtkWidget *hdr_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_pack_start(GTK_BOX(vbox), hdr_box, FALSE, FALSE, 0);

    GtkWidget *lbl_console = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(lbl_console),
                         "<b>Consola de Protocol (PCSP v1)</b>");
    gtk_box_pack_start(GTK_BOX(hdr_box), lbl_console, FALSE, FALSE, 0);

    GtkWidget *btn_clear = gtk_button_new_with_label("Clear Log");
    g_signal_connect(btn_clear, "clicked",
                     G_CALLBACK(on_clear_log_clicked), app);
    gtk_box_pack_end(GTK_BOX(hdr_box), btn_clear, FALSE, FALSE, 0);

    app->log_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(app->log_view), FALSE);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(app->log_view), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(app->log_view), TRUE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(app->log_view),
                                GTK_WRAP_WORD_CHAR);

    app->log_buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->log_view));
    gtk_text_buffer_create_tag(app->log_buffer, "ok",
                               "foreground", "#1b5e20", NULL);
    gtk_text_buffer_create_tag(app->log_buffer, "err",
                               "foreground", "#b71c1c", NULL);
    gtk_text_buffer_create_tag(app->log_buffer, "info",
                               "foreground", "#424242", NULL);

    GtkTextIter end_iter;
    gtk_text_buffer_get_end_iter(app->log_buffer, &end_iter);
    app->log_end_mark = gtk_text_buffer_create_mark(app->log_buffer,
                                                    "end", &end_iter, FALSE);

    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),
                                   GTK_POLICY_AUTOMATIC,
                                   GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_shadow_type(GTK_SCROLLED_WINDOW(scroll),
                                        GTK_SHADOW_IN);
    gtk_container_add(GTK_CONTAINER(scroll), app->log_view);
    gtk_box_pack_start(GTK_BOX(vbox), scroll, TRUE, TRUE, 0);

    return vbox;
}

int main(int argc, char *argv[])
{
    if (!gtk_init_check(&argc, &argv)) {
        fprintf(stderr,
                "Eroare: Nu s-a putut initializa GTK 3 (verifica DISPLAY / Wayland).\n");
        return 1;
    }

    AppState app;
    memset(&app, 0, sizeof(app));

    if (pcs_client_init(&app.client) != 0) {
        fprintf(stderr, "Eroare: pcs_client_init a esuat.\n");
        return 1;
    }
    if (pthread_mutex_init(&app.state_lock, NULL) != 0) {
        pcs_client_destroy(&app.client);
        fprintf(stderr, "Eroare: pthread_mutex_init a esuat.\n");
        return 1;
    }
    if (pthread_cond_init(&app.workers_done_cond, NULL) != 0) {
        pthread_mutex_destroy(&app.state_lock);
        pcs_client_destroy(&app.client);
        fprintf(stderr, "Eroare: pthread_cond_init a esuat.\n");
        return 1;
    }

    app.window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(app.window),
                         "Personal Cloud Storage — Client (TLS)");
    gtk_window_set_default_size(GTK_WINDOW(app.window), 980, 680);
    gtk_container_set_border_width(GTK_CONTAINER(app.window), 8);
    g_signal_connect(app.window, "destroy",
                     G_CALLBACK(on_window_destroy), &app);

    GtkWidget *main_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_container_add(GTK_CONTAINER(app.window), main_box);

    GtkWidget *paned = gtk_paned_new(GTK_ORIENTATION_VERTICAL);
    gtk_paned_set_position(GTK_PANED(paned), 440);
    gtk_box_pack_start(GTK_BOX(main_box), paned, TRUE, TRUE, 0);

    app.stack = gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(app.stack),
                                  GTK_STACK_TRANSITION_TYPE_SLIDE_LEFT_RIGHT);
    gtk_stack_add_named(GTK_STACK(app.stack), build_login_page(&app), "login");
    gtk_stack_add_named(GTK_STACK(app.stack), build_dashboard_page(&app),
                        "dashboard");
    gtk_stack_set_visible_child_name(GTK_STACK(app.stack), "login");

    GtkWidget *console_pane = build_console_pane(&app);
    gtk_paned_pack1(GTK_PANED(paned), app.stack, TRUE, FALSE);
    gtk_paned_pack2(GTK_PANED(paned), console_pane, FALSE, FALSE);

    console_append(&app, "info",
                   "Client TLS pregatit. Introdu IP/Port si apasa Connect.");

    gtk_widget_show_all(app.window);
    gtk_main();

    pthread_mutex_lock(&app.state_lock);
    app.shutting_down = 1;
    while (app.active_workers > 0) {
        pthread_cond_wait(&app.workers_done_cond, &app.state_lock);
    }
    pthread_mutex_unlock(&app.state_lock);

    while (g_main_context_pending(NULL)) {
        g_main_context_iteration(NULL, FALSE);
    }

    pcs_client_destroy(&app.client);
    pthread_cond_destroy(&app.workers_done_cond);
    pthread_mutex_destroy(&app.state_lock);
    return 0;
}
