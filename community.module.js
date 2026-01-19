export function initializeCommunityPage(app) {
    if (app._authToken) {
        const createBtn = document.getElementById('create-post-btn');
        if (createBtn) createBtn.style.display = 'inline-block';
        app.initCreatePostModal();
    }
    app.loadCommunityPosts();
}