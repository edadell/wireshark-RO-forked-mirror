/* io_graph_item.h
 * Definitions and functions for I/O graph items
 *
 * Copied from gtk/io_stat.c, (c) 2002 Ronnie Sahlberg
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"


#include <math.h>
#include <epan/epan_dissect.h>

#include <app/application_flavor.h>

#include <wsutil/nstime.h>

#include "ui/io_graph_item.h"

static void top_list_free(top_list_t *t);

#define DIST_SEPARATOR_HKEY     0x1F /* separator for hashtable keys */
#define DIST_SEPARATOR_UI       0x2C /* ',' separator for the UI     */

void io_graph_distribution_init(io_graph_distribution_t *distribution) {
    distribution->joint_counts = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    distribution->total_packets = 0;
    distribution->top = g_new0(top_list_t, 1);
}

void io_graph_distribution_reset(io_graph_distribution_t **distribution) {

    if (!distribution || !*distribution) {
        return;
    }

    io_graph_distribution_t *d = *distribution;

    top_list_free(d->top);
    d->top = NULL;

    if (d->joint_counts) {
        //g_hash_table_remove_all(d->joint_counts);
        g_hash_table_destroy(d->joint_counts);
        d->joint_counts = NULL;
    }

    g_free(d);
    *distribution = NULL;
}

static char * io_graph_distribution_build_key(const epan_dissect_t *edt, const io_graph_distribution_cfg_t *cfg)
{
    GString *key = g_string_new(NULL);

    for (guint k = 0; k < cfg->hf_indexes->len; k++) {
        int hf = g_array_index(cfg->hf_indexes, int, k);
        GPtrArray *finfos = proto_get_finfo_ptr_array(edt->tree, hf);

        /* While unexpected as we should reach this with some data,
         * it's still possible that a poorly written tshark filter (for example) gets us here.
         * In such case, just ignore and return, the caller would/should handle in some way.
         */
        if (finfos == NULL || finfos->len == 0) {
            g_string_free(key, TRUE);
            return NULL;
        }

        const field_info *fi = (field_info *)g_ptr_array_index(finfos, 0);
        char *s = fvalue_to_string_repr(NULL, fi->value, FTREPR_DISPLAY, BASE_NONE);

        if (k > 0)
            g_string_append_c(key, DIST_SEPARATOR_HKEY);

        g_string_append(key, s);
        wmem_free(NULL, s);
    }
    return g_string_free(key, FALSE);
}

static void top_entry_free(top_entry_t *e)
{
    if (!e)
        return;
    g_free(e->hkey);
    g_free(e);
}

static void top_list_free(top_list_t *t)
{
    if (!t)
        return;
    for (int i = 0; i < t->count; i++)
        top_entry_free(t->items[i]);
    g_free(t);
}

static void top_refresh_min(top_list_t *t)
{
    t->min_count = (t->count == TOP_N) ? t->items[TOP_N - 1]->count : 0;
}

static void top_bubble_up(top_list_t *t, int pos)
{
    while (pos > 0 && t->items[pos - 1]->count < t->items[pos]->count) {
        top_entry_t *tmp = t->items[pos - 1];
        t->items[pos - 1] = t->items[pos];
        t->items[pos] = tmp;
        pos--;
    }
}

static void top_insert(top_list_t *t, const char *key, uint32_t count)
{
    top_entry_t *e;
    int pos;

    /* we still don't have N entries, so add it */
    if (t->count < TOP_N) {
        e = g_new0(top_entry_t, 1);
        pos = t->count++;
    }
    /* one entry has to leave, to be replaced by this new one */
    else {
        e = t->items[TOP_N - 1];
        g_free(e->hkey);
        pos = TOP_N - 1;
    }

    e->hkey = g_strdup(key);
    e->count = count;
    t->items[pos] = e;

    /* it's still necessary to sort/refresh as a field can have multiple occurences in a packet */
    top_bubble_up(t, pos);
    top_refresh_min(t);
}

static void top_update_key(top_list_t *t, const char *key, uint32_t new_count)
{
    /* discard if we already have N entries and the suggested value is too low */
    if (t->count == TOP_N && new_count <= t->min_count)
        return;

    /* key already in top N ? then refresh it by sorting it again */
    for (int i = 0; i < t->count; i++) {
        if (strcmp((const char *)t->items[i]->hkey, key) == 0) {
            t->items[i]->count = new_count;
            top_bubble_up(t, i);
            top_refresh_min(t);
            return;
        }
    }

    /* Still not enough entries, add this new one */
    top_insert(t, key, new_count);
}

bool io_graph_distribution_record(io_graph_distribution_t **distribution,
                          const epan_dissect_t *edt,
                          const io_graph_distribution_cfg_t *cfg)
{
    if (distribution == NULL || cfg == NULL || cfg->hf_indexes == NULL ||
        cfg->hf_indexes->len == 0 || edt == NULL)
        return false;

    /* late packets can't be added but we are tracking them with a counter */
    // XXX - this information not really used for now
    if (*distribution != NULL && (*distribution)->joint_counts == NULL) {
        (*distribution)->late_packets++;
        return false;
    }

    char *key = io_graph_distribution_build_key(edt, cfg);
    if (key == NULL)
        return false;

    if (*distribution == NULL) {
        *distribution = g_new0(io_graph_distribution_t, 1);
        (*distribution)->joint_counts =
            g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    }

    gpointer orig_key = NULL;
    gpointer old = NULL;
    guint count = 0;

    if (g_hash_table_lookup_extended((*distribution)->joint_counts, key, &orig_key, &old))
        count = GPOINTER_TO_UINT(old);
    else
        orig_key = key;

    uint32_t new_count = (uint32_t)count + 1;

    g_hash_table_insert((*distribution)->joint_counts, key, GUINT_TO_POINTER(count + 1));
    (*distribution)->total_packets++;

    if (cfg->fillsTop && !(*distribution)->frozen) {
        if (!(*distribution)->top)
            (*distribution)->top = g_new0(top_list_t, 1);
        top_update_key((*distribution)->top, (const char *)orig_key, new_count);
    }

    return true;
}

double io_graph_nshannon_calculate(io_graph_distribution_t *distribution) {

    if (distribution == NULL || distribution->joint_counts == NULL || distribution->total_packets <= 1)
        return 0.0;

    double entropy_val = 0.0;
    double total = (double)distribution->total_packets;

    GHashTableIter iter;
    gpointer key, value;
    guint num_channels = 0;

    g_hash_table_iter_init(&iter, distribution->joint_counts);
    while(g_hash_table_iter_next(&iter, &key, &value)) {
        guint count = GPOINTER_TO_UINT(value);

        if (count == 0)
            continue;

        num_channels++;
        double p = (double)count / total;

        entropy_val -= p * log2(p);
    }

    if(num_channels<=1)
        return 0.0;

    // normalize H
    double max_entropy = log2((double)num_channels);

    // save for later (frozen period)
    distribution->entropy = entropy_val / max_entropy;

    return distribution->entropy;
}

double io_graph_nshannon_get(io_graph_distribution_t *d)
{
    if (!d) return 0.0;

    if (!d->frozen) {
        if (d->joint_counts) {
            d->entropy  = io_graph_nshannon_calculate(d);
        }
        else {
            d->entropy  = 0.0;
        }
    }
    return d->entropy;
}

void io_graph_nshannon_freeze(io_graph_distribution_t *d)
{
    if (!d || !d->joint_counts) return;

    g_hash_table_destroy(d->joint_counts);
    d->joint_counts = NULL;
    d->frozen = TRUE;
}

uint32_t io_graph_distinct_calculate(io_graph_distribution_t *distribution) {

    if (distribution == NULL || distribution->joint_counts == NULL || distribution->total_packets <= 1)
        return 0;

    distribution->distinct = g_hash_table_size(distribution->joint_counts);

    return distribution->distinct;
}

uint32_t io_graph_distinct_get(io_graph_distribution_t *d) {
    if (!d) return 0;

    if (!d->frozen) {
        if (d->joint_counts) {
            d->distinct  = io_graph_distinct_calculate(d);
        }
        else {
            d->distinct  = 0;
        }
    }
    return d->distinct;
}

void io_graph_distinct_freeze(io_graph_distribution_t *d) {
    if (!d || !d->joint_counts) return;

    g_hash_table_destroy(d->joint_counts);
    d->joint_counts = NULL;
    d->frozen = TRUE;
}

bool
io_graph_distribution_update(io_graph_item_t *item, const epan_dissect_t *edt,
                        const io_graph_distribution_cfg_t *cfg)
{
    return item != NULL && io_graph_distribution_record(&item->distribution, edt, cfg);
}

top_list_t *get_top_list(const io_graph_distribution_t *d) {
    if (!d || !d->top || d->top->count == 0)
        return NULL;
    return d->top;
}

int64_t get_io_graph_index(packet_info *pinfo, int interval) {
    nstime_t time_delta;

    ws_return_val_if(interval <= 0, -1);

    /*
     * Find in which interval this is supposed to go and store the interval index as idx
     */
    time_delta = pinfo->rel_ts;
    if (time_delta.nsecs<0) {
        time_delta.secs--;
        time_delta.nsecs += 1000000000;
    }
    if (time_delta.secs<0) {
        return -1;
    }
    return ((time_delta.secs*INT64_C(1000000) + time_delta.nsecs/1000) / interval);
}

GString *check_field_unit(const char *field_name, int *hf_index, io_graph_item_unit_t item_unit, const char* type_unit_name)
{
    GString *err_str = NULL;
    if (item_unit >= IOG_ITEM_UNIT_CALC_SUM) {
        header_field_info *hfi;

        const char *item_unit_names[NUM_IOG_ITEM_UNITS+1] = {
            "Packets",
            "Bytes",
            "Bits",
            "SUM",
            "COUNT FRAMES",
            "COUNT FIELDS",
            "MAX",
            "MIN",
            "AVG",
            "THROUGHPUT",
            "LOAD",
            "N-SHANNON",
            "DISTINCT",
            NULL
        };

        //Overwrite the first entry with the type-specific name
        item_unit_names[0] = type_unit_name;

        /* There was no field specified */
        if ((field_name == NULL) || (field_name[0] == 0)) {
            err_str = g_string_new("You didn't specify a field name.");
            return err_str;
        }

        /* The field could not be found */
        hfi = proto_registrar_get_byname(field_name);
        if (hfi == NULL) {
            err_str = g_string_new("");
            g_string_printf(err_str, "There is no field named '%s'.", field_name);
            return err_str;
        }

        if (hf_index) *hf_index = hfi->id;

        /* Check that the type is compatible */
        switch (hfi->type) {
        case FT_UINT8:
        case FT_UINT16:
        case FT_UINT24:
        case FT_UINT32:
        case FT_UINT64:
        case FT_INT8:
        case FT_INT16:
        case FT_INT24:
        case FT_INT32:
        case FT_INT64:
        case FT_FLOAT:
        case FT_DOUBLE:
            /* These values support all calculations except LOAD */
            switch (item_unit) {
            case IOG_ITEM_UNIT_CALC_LOAD:
                err_str = g_string_new("LOAD is only supported for relative-time fields.");
            default:
                break;
            }
            /* These types support all calculations */
            break;
        case FT_RELATIVE_TIME:
            /* This type only supports COUNT, MAX, MIN, AVG */
            switch (item_unit) {
            case IOG_ITEM_UNIT_CALC_SUM:
            case IOG_ITEM_UNIT_CALC_FRAMES:
            case IOG_ITEM_UNIT_CALC_FIELDS:
            case IOG_ITEM_UNIT_CALC_MAX:
            case IOG_ITEM_UNIT_CALC_MIN:
            case IOG_ITEM_UNIT_CALC_AVERAGE:
            case IOG_ITEM_UNIT_CALC_THROUGHPUT:
            case IOG_ITEM_UNIT_CALC_LOAD:
            case IOG_ITEM_UNIT_CALC_NSHANNON:
            case IOG_ITEM_UNIT_CALC_DISTINCT:
                break;
            default:
                ws_assert(item_unit < NUM_IOG_ITEM_UNITS);
                err_str = g_string_new("");
                g_string_printf(err_str, "\"%s\" is a relative-time field. %s calculations are not supported on it.",
                    field_name,
                    item_unit_names[item_unit]);
            }
            break;
        case FT_IPv4:
        case FT_IPv6:
            /* These types only supports Distribution operators (N-Shannon, Distinct) */
            if ((item_unit != IOG_ITEM_UNIT_CALC_NSHANNON) &&
                (item_unit != IOG_ITEM_UNIT_CALC_DISTINCT)) {
                err_str = g_string_new("");
                g_string_printf(err_str, "\"%s\" is not compatible with non Distribution operators. %s calculations are not supported on it.",
                    field_name,
                    item_unit_names[item_unit]);
            }
            break;
        default:
            if ((item_unit != IOG_ITEM_UNIT_CALC_FRAMES) &&
                (item_unit != IOG_ITEM_UNIT_CALC_FIELDS)) {
                err_str = g_string_new("");
                g_string_printf(err_str, "\"%s\" doesn't have integral or float values. %s calculations are not supported on it.",
                    field_name,
                    item_unit_names[item_unit]);
            }
            break;
        }
    }
    return err_str;
}

// Adapted from get_it_value in gtk/io_stat.c.
double get_io_graph_item(const io_graph_item_t *items_, io_graph_item_unit_t val_units_, int idx, int hf_index_, const capture_file *cap_file, int interval_, int cur_idx_, bool asAOT)
{
    double     value = 0;          /* FIXME: loss of precision, visible on the graph for small values */
    int        adv_type;
    const io_graph_item_t *item;
    uint32_t   interval;

    ws_return_val_if(idx < 0, 0);

    item = &items_[idx];

    // Basic units
    // XXX - Should we divide these counted values by the interval
    // so that they measure rates (as done with LOAD)? That might be
    // more meaningful and consistent.
    switch (val_units_) {
    case IOG_ITEM_UNIT_PACKETS:
        return asAOT ? WS_USECS_PER_SEC*item->frames/interval_ : item->frames;
    case IOG_ITEM_UNIT_BYTES:
        return (double)(asAOT ? WS_USECS_PER_SEC*item->bytes/interval_ : item->bytes);
    case IOG_ITEM_UNIT_BITS:
        return (double)(asAOT ? WS_USECS_PER_SEC*item->bytes*8/interval_ : item->bytes*8);
    case IOG_ITEM_UNIT_CALC_FRAMES:
        return item->frames;
    case IOG_ITEM_UNIT_CALC_FIELDS:
        return (double) item->fields;
    case IOG_ITEM_UNIT_CALC_NSHANNON:
        value = io_graph_nshannon_get(item->distribution);
        return value;
    case IOG_ITEM_UNIT_CALC_DISTINCT:
        value = io_graph_distinct_get(item->distribution);
        return value;
    default:
        /* If it's COUNT_TYPE_ADVANCED but not one of the
         * generic ones we'll get it when we switch on the
         * adv_type below. */
        break;
    }

    if (hf_index_ < 0) {
        return 0;
    }
    // Advanced units
    adv_type = proto_registrar_get_ftype(hf_index_);
    switch (adv_type) {

    case FT_INT8:
    case FT_INT16:
    case FT_INT24:
    case FT_INT32:
    case FT_INT40:
    case FT_INT48:
    case FT_INT56:
    case FT_INT64:
        switch (val_units_) {
        case IOG_ITEM_UNIT_CALC_SUM:
            value = item->double_tot;
            break;
        case IOG_ITEM_UNIT_CALC_MAX:
            value = (double)item->int_max;
            break;
        case IOG_ITEM_UNIT_CALC_MIN:
            value = (double)item->int_min;
            break;
        case IOG_ITEM_UNIT_CALC_THROUGHPUT:
            value = item->double_tot*WS_USECS_PER_SEC/interval_;
            break;
        case IOG_ITEM_UNIT_CALC_AVERAGE:
            if (item->fields) {
                value = item->double_tot / item->fields;
            } else {
                value = 0;
            }
            break;
        default:
            break;
        }
        break;

    case FT_UINT8:
    case FT_UINT16:
    case FT_UINT24:
    case FT_UINT32:
    case FT_UINT40:
    case FT_UINT48:
    case FT_UINT56:
    case FT_UINT64:
        switch (val_units_) {
        case IOG_ITEM_UNIT_CALC_SUM:
            value = item->double_tot;
            break;
        case IOG_ITEM_UNIT_CALC_MAX:
            value = (double)item->uint_max;
            break;
        case IOG_ITEM_UNIT_CALC_MIN:
            value = (double)item->uint_min;
            break;
        case IOG_ITEM_UNIT_CALC_THROUGHPUT:
            value = item->double_tot*WS_USECS_PER_SEC/interval_;
            break;
        case IOG_ITEM_UNIT_CALC_AVERAGE:
            if (item->fields) {
                value = item->double_tot / item->fields;
            } else {
                value = 0;
            }
            break;
        default:
            break;
        }
        break;

    case FT_DOUBLE:
    case FT_FLOAT:
        switch (val_units_) {
        case IOG_ITEM_UNIT_CALC_SUM:
            value = item->double_tot;
            break;
        case IOG_ITEM_UNIT_CALC_MAX:
            value = item->double_max;
            break;
        case IOG_ITEM_UNIT_CALC_MIN:
            value = item->double_min;
            break;
        case IOG_ITEM_UNIT_CALC_AVERAGE:
            if (item->fields) {
                value = item->double_tot / item->fields;
            } else {
                value = 0;
            }
            break;
        default:
            break;
        }
        break;

    case FT_RELATIVE_TIME:
        switch (val_units_) {
        case IOG_ITEM_UNIT_CALC_MAX:
            value = nstime_to_sec(&item->time_max);
            break;
        case IOG_ITEM_UNIT_CALC_MIN:
            value = nstime_to_sec(&item->time_min);
            break;
        case IOG_ITEM_UNIT_CALC_SUM:
            value = nstime_to_sec(&item->time_tot);
            break;
        case IOG_ITEM_UNIT_CALC_AVERAGE:
            if (item->fields) {
                value = nstime_to_sec(&item->time_tot) / item->fields;
            } else {
                value = 0;
            }
            break;
        case IOG_ITEM_UNIT_CALC_LOAD:
            // "LOAD graphs plot the QUEUE-depth of the connection over time"
            // (for response time fields such as smb.time, rpc.time, etc.)
            // This interval is expressed in microseconds.
            if (idx == cur_idx_ && cap_file) {
                // If this is the last interval, it may not be full width.
                uint64_t start_us = (uint64_t)interval_ * idx;
                nstime_t timediff = NSTIME_INIT_SECS_USECS(start_us / 1000000, start_us % 1000000);
                nstime_delta(&timediff, &cap_file->elapsed_time, &timediff);
                interval = (uint32_t)(1000*nstime_to_msec(&timediff) + 0.5);
            } else {
                interval = interval_;
            }
            value = (1000 * nstime_to_msec(&item->time_tot)) / interval;
            break;
        default:
            break;
        }
        break;
    default:
        break;
    }
    return value;
}
