rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {

    function isSignedIn() {
      return request.auth != null;
    }

    function isOwner(uid) {
      return isSignedIn() && request.auth.uid == uid;
    }

    // Users collection: any signed-in student can read profiles, users can only write their own
    match /users/{userId} {
      allow read: if isSignedIn();
      allow create: if isOwner(userId);
      allow update: if isSignedIn();
      allow delete: if false;
    }

    // Items collection: public catalog read, authenticated owner write/update/delete
    match /items/{itemId} {
      allow read: if true;
      allow create: if isSignedIn()
        && request.resource.data.ownerId == request.auth.uid
        && request.resource.data.dailyPrice >= 1000
        && request.resource.data.deposit >= 0;
      allow update: if isSignedIn()
        && (resource.data.ownerId == request.auth.uid
            || request.resource.data.diff(resource.data).affectedKeys().hasOnly(['ratingAvg', 'ratingCount']));
      allow delete: if isOwner(resource.data.ownerId);
    }

    // Bookings collection: active bookings readable for date-conflict checks; participants can read/update
    match /bookings/{bookingId} {
      allow read: if resource.data.status in ['APPROVED', 'ONGOING']
        || (isSignedIn() && (resource.data.renterId == request.auth.uid || resource.data.ownerId == request.auth.uid));

      allow create: if isSignedIn()
        && request.resource.data.renterId == request.auth.uid
        && request.resource.data.renterId != request.resource.data.ownerId
        && request.resource.data.status == 'PENDING'
        && request.resource.data.days >= 1;

      allow update: if isSignedIn()
        && (resource.data.ownerId == request.auth.uid || resource.data.renterId == request.auth.uid);

      allow delete: if false;
    }

    // Reviews collection: public read, authenticated renter creation
    match /reviews/{reviewId} {
      allow read: if true;
      allow create: if isSignedIn()
        && request.resource.data.renterId == request.auth.uid
        && request.resource.data.rating >= 1
        && request.resource.data.rating <= 5;
      allow update, delete: if false;
    }
  }
}