//! API endpoint constants and URL building.
//!
//! This module provides constants for all Plurk API endpoints and helper
//! functions for building full API URLs.

use crate::types::BASE_URL;

// OAuth endpoints
/// OAuth request token endpoint (`/OAuth/request_token`)
pub const OAUTH_REQUEST_TOKEN: &str = "/OAuth/request_token";

/// OAuth authorization URL (`/OAuth/authorize`)
pub const OAUTH_AUTHORIZE: &str = "/OAuth/authorize";

/// OAuth access token endpoint (`/OAuth/access_token`)
pub const OAUTH_ACCESS_TOKEN: &str = "/OAuth/access_token";

// User endpoints
/// Get current user's profile (`/APP/Users/me`)
pub const USERS_ME: &str = "/APP/Users/me";

/// Update current user's profile (`/APP/Users/update`)
pub const USERS_UPDATE: &str = "/APP/Users/update";

/// Get public profile of a user (`/APP/Users/getPublicProfile`)
pub const USERS_PUBLIC_PROFILE: &str = "/APP/Users/getPublicProfile";

/// Get user's karma stats (`/APP/Users/getKarmaStats`)
pub const USERS_KARMA_STATS: &str = "/APP/Users/getKarmaStats";

// Timeline endpoints
/// Get plurks from timeline (`/APP/Timeline/getPlurks`)
pub const TIMELINE_GET_PLURKS: &str = "/APP/Timeline/getPlurks";

/// Get a single plurk (`/APP/Timeline/getPlurk`)
pub const TIMELINE_GET_PLURK: &str = "/APP/Timeline/getPlurk";

/// Get unread plurks count (`/APP/Timeline/getUnreadCount`)
pub const TIMELINE_UNREAD_COUNT: &str = "/APP/Timeline/getUnreadCount";

/// Post a new plurk (`/APP/Timeline/plurkAdd`)
pub const TIMELINE_PLURK_ADD: &str = "/APP/Timeline/plurkAdd";

/// Delete a plurk (`/APP/Timeline/plurkDelete`)
pub const TIMELINE_PLURK_DELETE: &str = "/APP/Timeline/plurkDelete";

/// Edit a plurk (`/APP/Timeline/plurkEdit`)
pub const TIMELINE_PLURK_EDIT: &str = "/APP/Timeline/plurkEdit";

/// Mute plurks from a user (`/APP/Timeline/mutePlurks`)
pub const TIMELINE_MUTE_PLURKS: &str = "/APP/Timeline/mutePlurks";

/// Unmute plurks from a user (`/APP/Timeline/unmutePlurks`)
pub const TIMELINE_UNMUTE_PLURKS: &str = "/APP/Timeline/unmutePlurks";

/// Favorite a plurk (`/APP/Timeline/favoritePlurks`)
pub const TIMELINE_FAVORITE: &str = "/APP/Timeline/favoritePlurks";

/// Unfavorite a plurk (`/APP/Timeline/unfavoritePlurks`)
pub const TIMELINE_UNFAVORITE: &str = "/APP/Timeline/unfavoritePlurks";

/// Replurk a plurk (`/APP/Timeline/replurk`)
pub const TIMELINE_REPLURK: &str = "/APP/Timeline/replurk";

/// Unreplurk a plurk (`/APP/Timeline/unreplurk`)
pub const TIMELINE_UNREPLURK: &str = "/APP/Timeline/unreplurk";

/// Mark plurks as read (`/APP/Timeline/markAsRead`)
pub const TIMELINE_MARK_AS_READ: &str = "/APP/Timeline/markAsRead";

/// Upload a picture (`/APP/Timeline/uploadPicture`)
pub const TIMELINE_UPLOAD_PICTURE: &str = "/APP/Timeline/uploadPicture";

// Response endpoints (comments on plurks)
/// Get responses for a plurk (`/APP/Responses/get`)
pub const RESPONSES_GET: &str = "/APP/Responses/get";

/// Add a response to a plurk (`/APP/Responses/responseAdd`)
pub const RESPONSES_ADD: &str = "/APP/Responses/responseAdd";

/// Delete a response (`/APP/Responses/responseDelete`)
pub const RESPONSES_DELETE: &str = "/APP/Responses/responseDelete";

// Friends/Fans endpoints
/// Get user's friends (`/APP/FriendsFans/getFriendsByOffset`)
pub const FRIENDS_GET: &str = "/APP/FriendsFans/getFriendsByOffset";

/// Get user's fans (`/APP/FriendsFans/getFansByOffset`)
pub const FANS_GET: &str = "/APP/FriendsFans/getFansByOffset";

/// Get following list (`/APP/FriendsFans/getFollowingByOffset`)
pub const FOLLOWING_GET: &str = "/APP/FriendsFans/getFollowingByOffset";

/// Become someone's friend (`/APP/FriendsFans/becomeFriend`)
pub const FRIENDS_BECOME: &str = "/APP/FriendsFans/becomeFriend";

/// Remove friend (`/APP/FriendsFans/removeAsFriend`)
pub const FRIENDS_REMOVE: &str = "/APP/FriendsFans/removeAsFriend";

/// Become someone's fan (`/APP/FriendsFans/becomeFan`)
pub const FANS_BECOME: &str = "/APP/FriendsFans/becomeFan";

/// Set user as following (`/APP/FriendsFans/setFollowing`)
pub const FOLLOWING_SET: &str = "/APP/FriendsFans/setFollowing";

// Alerts/Notifications endpoints
/// Get active alerts (`/APP/Alerts/getActive`)
pub const ALERTS_GET_ACTIVE: &str = "/APP/Alerts/getActive";

/// Get alert history (`/APP/Alerts/getHistory`)
pub const ALERTS_GET_HISTORY: &str = "/APP/Alerts/getHistory";

/// Add all friends as fans (`/APP/Alerts/addAllAsFan`)
pub const ALERTS_ADD_ALL_AS_FAN: &str = "/APP/Alerts/addAllAsFan";

/// Add all friends and become fan (`/APP/Alerts/addAllAsFriends`)
pub const ALERTS_ADD_ALL_AS_FRIENDS: &str = "/APP/Alerts/addAllAsFriends";

/// Add as friend (`/APP/Alerts/addAsFan`)
pub const ALERTS_ADD_AS_FAN: &str = "/APP/Alerts/addAsFan";

/// Add as friend and fan (`/APP/Alerts/addAsFriend`)
pub const ALERTS_ADD_AS_FRIEND: &str = "/APP/Alerts/addAsFriend";

/// Deny friend request (`/APP/Alerts/denyFriendship`)
pub const ALERTS_DENY_FRIENDSHIP: &str = "/APP/Alerts/denyFriendship";

/// Remove notification (`/APP/Alerts/removeNotification`)
pub const ALERTS_REMOVE_NOTIFICATION: &str = "/APP/Alerts/removeNotification";

// Search endpoints
/// Search for plurks (`/APP/PlurkSearch/search`)
pub const SEARCH_PLURKS: &str = "/APP/PlurkSearch/search";

/// Search for users (`/APP/UserSearch/search`)
pub const SEARCH_USERS: &str = "/APP/UserSearch/search";

// Emoticons endpoint
/// Get available emoticons (`/APP/Emoticons/get`)
pub const EMOTICONS_GET: &str = "/APP/Emoticons/get";

// Blocks endpoint
/// Get blocked users (`/APP/Blocks/get`)
pub const BLOCKS_GET: &str = "/APP/Blocks/get";

/// Block a user (`/APP/Blocks/block`)
pub const BLOCKS_BLOCK: &str = "/APP/Blocks/block";

/// Unblock a user (`/APP/Blocks/unblock`)
pub const BLOCKS_UNBLOCK: &str = "/APP/Blocks/unblock";

// Cliques endpoints (user-defined groups)
/// Get user's cliques (`/APP/Cliques/get_cliques`)
pub const CLIQUES_GET: &str = "/APP/Cliques/get_cliques";

/// Get clique details (`/APP/Cliques/get_clique`)
pub const CLIQUES_GET_CLIQUE: &str = "/APP/Cliques/get_clique";

/// Create a clique (`/APP/Cliques/create_clique`)
pub const CLIQUES_CREATE: &str = "/APP/Cliques/create_clique";

/// Rename a clique (`/APP/Cliques/rename_clique`)
pub const CLIQUES_RENAME: &str = "/APP/Cliques/rename_clique";

/// Add user to clique (`/APP/Cliques/add`)
pub const CLIQUES_ADD: &str = "/APP/Cliques/add";

/// Remove user from clique (`/APP/Cliques/remove`)
pub const CLIQUES_REMOVE: &str = "/APP/Cliques/remove";

// Polling endpoints (Comet)
/// Get Comet channel (`/APP/Realtime/getUserChannel`)
pub const REALTIME_GET_CHANNEL: &str = "/APP/Realtime/getUserChannel";

// Profile endpoints
/// Get own profile (`/APP/Profile/getOwnProfile`)
pub const PROFILE_GET_OWN: &str = "/APP/Profile/getOwnProfile";

/// Get public profiles (`/APP/Profile/getPublicProfile`)
pub const PROFILE_GET_PUBLIC: &str = "/APP/Profile/getPublicProfile";

// OAuth/Test endpoints
/// Check time (`/APP/checkTime`)
pub const CHECK_TIME: &str = "/APP/checkTime";

/// Echo test (`/APP/echo`)
pub const ECHO: &str = "/APP/echo";

/// Check token validity (`/APP/checkToken`)
pub const CHECK_TOKEN: &str = "/APP/checkToken";

/// Expires token (`/APP/expireToken`)
pub const EXPIRE_TOKEN: &str = "/APP/expireToken";

/// Builds a full API URL from an endpoint path.
///
/// # Arguments
///
/// * `endpoint` - The endpoint path (e.g., "/APP/Users/me")
///
/// # Returns
///
/// The complete URL including the base URL
///
/// # Examples
///
/// ```
/// use plurrrk::client::endpoints::{api_url, USERS_ME};
///
/// let url = api_url(USERS_ME);
/// assert_eq!(url, "https://www.plurk.com/APP/Users/me");
/// ```
pub fn api_url(endpoint: &str) -> String {
    format!("{}{}", BASE_URL, endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_api_url() {
        let url = api_url(USERS_ME);
        assert_eq!(url, "https://www.plurk.com/APP/Users/me");

        let url = api_url(TIMELINE_GET_PLURKS);
        assert_eq!(url, "https://www.plurk.com/APP/Timeline/getPlurks");
    }

    #[test]
    fn test_oauth_endpoints() {
        assert_eq!(OAUTH_REQUEST_TOKEN, "/OAuth/request_token");
        assert_eq!(OAUTH_AUTHORIZE, "/OAuth/authorize");
        assert_eq!(OAUTH_ACCESS_TOKEN, "/OAuth/access_token");
    }

    #[test]
    fn test_user_endpoints() {
        assert_eq!(USERS_ME, "/APP/Users/me");
        assert_eq!(USERS_UPDATE, "/APP/Users/update");
    }

    #[test]
    fn test_timeline_endpoints() {
        assert_eq!(TIMELINE_GET_PLURKS, "/APP/Timeline/getPlurks");
        assert_eq!(TIMELINE_PLURK_ADD, "/APP/Timeline/plurkAdd");
        assert_eq!(TIMELINE_PLURK_DELETE, "/APP/Timeline/plurkDelete");
    }

    #[test]
    fn test_response_endpoints() {
        assert_eq!(RESPONSES_GET, "/APP/Responses/get");
        assert_eq!(RESPONSES_ADD, "/APP/Responses/responseAdd");
        assert_eq!(RESPONSES_DELETE, "/APP/Responses/responseDelete");
    }
}
