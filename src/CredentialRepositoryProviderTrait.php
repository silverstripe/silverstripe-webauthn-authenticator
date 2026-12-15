<?php

declare(strict_types=1);

namespace SilverStripe\WebAuthn;

use SilverStripe\MFA\Model\RegisteredMethod;
use SilverStripe\MFA\Service\RegisteredMethodManager;
use SilverStripe\MFA\Store\StoreInterface;
use SilverStripe\Security\Member;
use Webauthn\PublicKeyCredentialUserEntity;

trait CredentialRepositoryProviderTrait
{
    /**
     * @param StoreInterface $store
     * @param RegisteredMethod|null $registeredMethod
     * @return CredentialRepository
     */
    protected function getCredentialRepository(
        StoreInterface $store,
        ?RegisteredMethod $registeredMethod = null
    ): CredentialRepository {
        $state = $store->getState();

        // Check state from the store (session)
        if (isset($state['repository']) && $state['repository'] instanceof CredentialRepository) {
            return $state['repository'];
        }

        // Check if the member has an existing webauthn registered method to add to
        $member = $store->getMember();
        if (!$registeredMethod) {
            $registeredMethod = RegisteredMethodManager::singleton()->getFromMember(
                $member,
                new Method()
            );
        }

        if ($registeredMethod) {
            $credentialRepository = CredentialRepository::fromArray(
                (array) json_decode($registeredMethod->Data ?? '', true),
                (string) $member->ID
            );
        } else {
            $credentialRepository = new CredentialRepository((string) $member->ID);
        }

        // Persist the credential repository in the store
        $store->addState(['repository' => $credentialRepository]);

        return $credentialRepository;
    }

    /**
     * @param Member $member
     * @return PublicKeyCredentialUserEntity
     */
    protected function getUserEntity(Member $member): PublicKeyCredentialUserEntity
    {
        $name = $this->getUserEntityName($member);
        return PublicKeyCredentialUserEntity::create(
            $name,
            (string) $member->ID,
            $name
        );
    }

    /**
     * The name and display name of the member's WebAuthn user entity: the member's name, else the email, else
     * the member ID (the user handle). Member::getName() is null for a member with neither first name nor
     * surname, and webauthn-lib requires a string, so passing it on as is was a TypeError (an HTTP 500) at the
     * start of registration and of login.
     *
     * @param Member $member
     * @return string never empty
     */
    protected function getUserEntityName(Member $member): string
    {
        // trim(): a name or email of only spaces would show as blank in the browser's dialog
        foreach ([$member->getName(), $member->Email] as $candidate) {
            $candidate = trim((string) $candidate);
            if ($candidate !== '') {
                return $candidate;
            }
        }
        // stable for the member and never empty; it is also the user handle, so it identifies nothing new
        return (string) $member->ID;
    }
}
